//! Single-owner operator console actor: serialized approval queue, cancel-and-swap
//! protection, live auto-approve timer, single terminal writer, and write-before-exec
//! audit enforcement.

use std::io::{self, BufRead, IsTerminal, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::SystemTime;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, sleep_until};

use crate::audit::{AuditRecord, AuditSink};
use crate::policy::{
    ApprovalMode, ApprovalPolicy, ConsoleCommand, ExpiryBehavior, OperatorReply, PolicyEvaluation,
    parse_console_command, parse_operator_reply,
};
use crate::sanitize::{format_command_for_prompt, sanitize_for_terminal};
use crate::types::{
    ApprovalDecision, DenyReason, PeerCred, RequestId, ValidatedCommand, ValidatedCwd,
};

/// Maximum queued approval requests before failing closed with `DenyReason::QueueFull`.
pub const MAX_PENDING_PROMPTS: usize = 64;

const MAX_LOG_QUEUE: usize = 256;
const MAX_STDIN_QUEUE: usize = 64;
const PROMPT_LINE: &str = "Approve? [y/N/a <dur>]: ";
const CANCEL_ACK_PROMPT: &str = "Press Enter to continue... ";

/// Pending execution approval request routed to the operator actor.
#[derive(Debug)]
pub struct ApprovalRequest {
    pub request_id: RequestId,
    pub peer: PeerCred,
    pub caller_comm: Option<String>,
    pub cwd: ValidatedCwd,
    pub cmd: ValidatedCommand,
    pub reply_tx: oneshot::Sender<ApprovalDecision>,
    pub cancelled: watch::Receiver<bool>,
}

/// Cloneable handle used by connection tasks to submit approval requests and
/// emit console log lines through the single terminal writer.
#[derive(Clone, Debug)]
pub struct OperatorHandle {
    approval_tx: mpsc::Sender<ApprovalRequest>,
    log_tx: mpsc::Sender<String>,
}

impl OperatorHandle {
    /// Enqueue a request for approval without blocking; fails closed with
    /// `QueueFull` or `ServerShuttingDown` when the queue is full or closed.
    pub fn request_approval(&self, req: ApprovalRequest) -> Result<(), DenyReason> {
        match self.approval_tx.try_send(req) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => Err(DenyReason::QueueFull),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(DenyReason::ServerShuttingDown),
        }
    }

    /// Enqueue a console log line for the single terminal writer (best-effort non-blocking).
    pub fn log_event(&self, line: String) {
        let _ = self.log_tx.try_send(line);
    }
}

/// Lifecycle signals coordinated between `OperatorActor` and `server::run_server`.
#[derive(Debug)]
pub struct OperatorSignals {
    /// Becomes `true` when the operator enters `q`/`quit` or closes stdin (EOF).
    pub shutdown_rx: watch::Receiver<bool>,
    /// Becomes `true` when `--auto-only` (`StopAccepting`) expires.
    pub auto_only_expired_rx: watch::Receiver<bool>,
    /// Set to `true` by the server when external shutdown (`SIGINT`/`SIGTERM`) begins,
    /// instructing `OperatorActor` to deny any active/queued prompts with
    /// `ServerShuttingDown` while continuing to flush console logs until `stop_actor_tx`.
    pub begin_shutdown_tx: watch::Sender<bool>,
    /// Set to `true` by the server once listener + in-flight commands have drained,
    /// allowing `OperatorActor` to flush remaining logs and exit.
    pub stop_actor_tx: watch::Sender<bool>,
}

/// Narrow boundary for flushing unread kernel TTY input before displaying a prompt.
pub trait TtyInputFlusher: Send {
    fn flush_input(&self);
}

/// Production TTY input flusher calling `tcflush(stdin, TCIFLUSH)` when stdin is a TTY.
#[derive(Debug, Default)]
pub struct RealTtyFlusher;

impl TtyInputFlusher for RealTtyFlusher {
    fn flush_input(&self) {
        let stdin = io::stdin();
        if stdin.is_terminal() {
            let _ = rustix::termios::tcflush(stdin, rustix::termios::QueueSelector::IFlush);
        }
    }
}

/// No-op TTY flusher for non-TTY modes and deterministic unit tests.
#[derive(Debug, Default)]
pub struct NoopFlusher;

impl TtyInputFlusher for NoopFlusher {
    fn flush_input(&self) {}
}

/// Spawn a detached OS thread reading operator stdin lines into a bounded channel.
///
/// Using a detached OS thread (never `tokio::io::stdin()` or `spawn_blocking`)
/// guarantees Tokio runtime shutdown never hangs waiting on an open TTY stdin.
pub fn spawn_stdin_reader_thread() -> io::Result<mpsc::Receiver<String>> {
    let (tx, rx) = mpsc::channel(MAX_STDIN_QUEUE);
    std::thread::Builder::new()
        .name("rootgate-operator-stdin".to_owned())
        .spawn(move || {
            let stdin = io::stdin();
            let mut locked = stdin.lock();
            let mut line = String::new();
            loop {
                line.clear();
                match locked.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if tx.blocking_send(line.clone()).is_err() {
                            break;
                        }
                    }
                }
            }
        })?;
    Ok(rx)
}

/// Single-owner operator actor coordinating approval policy, console I/O, and
/// write-before-exec audit persistence.
pub struct OperatorActor {
    policy: ApprovalPolicy,
    audit_sink: Arc<dyn AuditSink>,
    console: Box<dyn Write + Send>,
    flusher: Box<dyn TtyInputFlusher + Send>,
    stdin_rx: Option<mpsc::Receiver<String>>,
    approval_rx: mpsc::Receiver<ApprovalRequest>,
    log_rx: mpsc::Receiver<String>,
    log_open: bool,
    active_commands: Arc<AtomicUsize>,
    shutdown_tx: watch::Sender<bool>,
    auto_only_expired_tx: watch::Sender<bool>,
    begin_shutdown_rx: watch::Receiver<bool>,
    begin_shutdown_handled: bool,
    stop_actor_rx: watch::Receiver<bool>,
    shutdown_reason: Option<DenyReason>,
}

impl OperatorActor {
    pub fn new(
        policy: ApprovalPolicy,
        audit_sink: Arc<dyn AuditSink>,
        console: Box<dyn Write + Send>,
        flusher: Box<dyn TtyInputFlusher + Send>,
        stdin_rx: Option<mpsc::Receiver<String>>,
        active_commands: Arc<AtomicUsize>,
    ) -> (Self, OperatorHandle, OperatorSignals) {
        let (approval_tx, approval_rx) = mpsc::channel(MAX_PENDING_PROMPTS);
        let (log_tx, log_rx) = mpsc::channel(MAX_LOG_QUEUE);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (auto_only_expired_tx, auto_only_expired_rx) = watch::channel(false);
        let (begin_shutdown_tx, begin_shutdown_rx) = watch::channel(false);
        let (stop_actor_tx, stop_actor_rx) = watch::channel(false);

        let actor = Self {
            policy,
            audit_sink,
            console,
            flusher,
            stdin_rx,
            approval_rx,
            log_rx,
            log_open: true,
            active_commands,
            shutdown_tx,
            auto_only_expired_tx,
            begin_shutdown_rx,
            begin_shutdown_handled: false,
            stop_actor_rx,
            shutdown_reason: None,
        };
        let handle = OperatorHandle {
            approval_tx,
            log_tx,
        };
        let signals = OperatorSignals {
            shutdown_rx,
            auto_only_expired_rx,
            begin_shutdown_tx,
            stop_actor_tx,
        };
        (actor, handle, signals)
    }

    /// Run the operator actor until `stop_actor_tx` signals completion (or is dropped).
    pub async fn run(mut self) {
        let mut approval_open = true;

        loop {
            if *self.stop_actor_rx.borrow_and_update() {
                break;
            }
            if !self.begin_shutdown_handled && *self.begin_shutdown_rx.borrow_and_update() {
                self.handle_server_begin_shutdown();
            }

            let next_expiry = self.policy.next_expiry();
            let has_stdin = self.stdin_rx.is_some();

            tokio::select! {
                changed = self.stop_actor_rx.changed() => {
                    if changed.is_err() || *self.stop_actor_rx.borrow_and_update() {
                        break;
                    }
                }
                changed = self.begin_shutdown_rx.changed(), if !self.begin_shutdown_handled => {
                    if changed.is_err() || *self.begin_shutdown_rx.borrow_and_update() {
                        self.handle_server_begin_shutdown();
                    }
                }
                log_opt = self.log_rx.recv(), if self.log_open => {
                    match log_opt {
                        Some(line) => self.write_line(&line),
                        None => self.log_open = false,
                    }
                }
                () = async {
                    if let Some(deadline) = next_expiry {
                        sleep_until(deadline).await;
                    }
                }, if next_expiry.is_some() => {
                    let _ = self.evaluate_policy_now();
                }
                req_opt = self.approval_rx.recv(), if approval_open => {
                    match req_opt {
                        Some(req) => self.handle_approval_request(req).await,
                        None => approval_open = false,
                    }
                }
                line_opt = recv_optional_stdin(&mut self.stdin_rx), if has_stdin => {
                    match line_opt {
                        Some(line) => self.handle_idle_console_line(&line),
                        None => {
                            self.stdin_rx = None;
                            self.write_line("[rootgate] operator stdin closed; initiating shutdown");
                            self.trigger_operator_shutdown(DenyReason::OperatorClosed);
                        }
                    }
                }
            }
        }

        // Flush any queued logs and deny any remaining queued prompts cleanly.
        self.drain_queued_approvals(DenyReason::ServerShuttingDown);
        while let Ok(line) = self.log_rx.try_recv() {
            self.write_line(&line);
        }
        let _ = self.console.flush();
    }

    fn evaluate_policy_now(&mut self) -> PolicyEvaluation {
        let prev_mode = self.policy.mode();
        let eval = self.policy.evaluate(Instant::now());

        if let ApprovalMode::AutoUntil { on_expiry, .. } = prev_mode {
            match (on_expiry, eval) {
                (ExpiryBehavior::RevertToManual, PolicyEvaluation::NeedPrompt) => {
                    self.write_line(
                        "[rootgate] auto-approve window expired; reverted to manual mode",
                    );
                    self.record_mode_changed("auto_expired -> manual");
                }
                (ExpiryBehavior::StopAccepting, PolicyEvaluation::ExpiredStop) => {
                    self.write_line(
                        "[rootgate] auto-only window expired; closing listener and draining active commands",
                    );
                    self.record_mode_changed("auto_only_expired -> stopped");
                    let _ = self.auto_only_expired_tx.send(true);
                    self.drain_queued_approvals(DenyReason::AutoWindowExpired);
                }
                _ => {}
            }
        }

        eval
    }

    fn handle_idle_console_line(&mut self, line: &str) {
        match parse_console_command(line) {
            Ok(None) => {}
            Ok(Some(ConsoleCommand::RevokeAuto)) => {
                let now = Instant::now();
                if self.policy.revoke_auto(now) {
                    self.write_line("[rootgate] auto-approve revoked; switched to manual mode");
                    self.record_mode_changed("operator_revoked -> manual");
                } else if self.policy.is_stop_accepting() {
                    self.write_line("[rootgate] cannot revoke in auto-only mode");
                } else {
                    self.write_line("[rootgate] already in manual mode");
                }
            }
            Ok(Some(ConsoleCommand::SetAuto(dur))) => {
                match self.policy.enable_auto(Instant::now(), dur) {
                    Ok(_) => {
                        self.write_line(&format!("[rootgate] auto-approve enabled for {dur}"));
                        self.record_mode_changed(&format!("operator_auto -> {dur}"));
                    }
                    Err(err) => {
                        self.write_line(&format!("[rootgate] {err}"));
                    }
                }
            }
            Ok(Some(ConsoleCommand::Status)) => {
                let summary = self.policy.mode_summary(Instant::now());
                let active = self.active_commands.load(Ordering::Relaxed);
                self.write_line(&format!(
                    "[rootgate] mode: {summary}, active commands: {active}"
                ));
            }
            Ok(Some(ConsoleCommand::Shutdown)) => {
                self.write_line("[rootgate] operator requested shutdown");
                self.trigger_operator_shutdown(DenyReason::OperatorClosed);
            }
            Err(err) => {
                self.write_line(&format!(
                    "[rootgate] {err} (commands: a <dur>, s/m, status/?, q/quit)"
                ));
            }
        }
    }

    async fn handle_approval_request(&mut self, mut req: ApprovalRequest) {
        if req.reply_tx.is_closed() || *req.cancelled.borrow_and_update() {
            return;
        }

        if let Some(reason) = self.shutdown_reason {
            self.deny_with_audit(req, reason);
            return;
        }

        // Write `requested` audit event first; fail closed on audit failure.
        let requested_rec = AuditRecord::requested(
            SystemTime::now(),
            req.request_id,
            req.peer,
            &req.cwd,
            &req.cmd,
        );
        if let Err(err) = self.audit_sink.record(&requested_rec) {
            self.write_line(&format!(
                "[#{}] DENIED (audit_failure): {err}",
                req.request_id
            ));
            let _ = req
                .reply_tx
                .send(ApprovalDecision::Denied(DenyReason::AuditFailure));
            return;
        }

        match self.evaluate_policy_now() {
            PolicyEvaluation::ExpiredStop => {
                self.write_line(&format!(
                    "[#{}] denied (auto_window_expired)",
                    req.request_id
                ));
                self.deny_with_audit(req, DenyReason::AutoWindowExpired);
            }
            PolicyEvaluation::AutoApprove { remaining } => {
                let decision = ApprovalDecision::AutoApproved { remaining };
                let decision_rec =
                    AuditRecord::decision(SystemTime::now(), req.request_id, req.peer, decision);
                if let Err(err) = self.audit_sink.record(&decision_rec) {
                    self.write_line(&format!(
                        "[#{}] DENIED (audit_failure): {err}",
                        req.request_id
                    ));
                    let _ = req
                        .reply_tx
                        .send(ApprovalDecision::Denied(DenyReason::AuditFailure));
                    return;
                }
                let secs = remaining
                    .as_secs()
                    .saturating_add(u64::from(remaining.subsec_nanos() > 0));
                let safe_prog = sanitize_for_terminal(req.cmd.program());
                self.write_line(&format!(
                    "[#{}] auto-approved ({secs}s remaining): {}",
                    req.request_id, safe_prog
                ));
                let _ = req.reply_tx.send(decision);
            }
            PolicyEvaluation::NeedPrompt => {
                self.prompt_operator(req).await;
            }
        }
    }

    async fn prompt_operator(&mut self, mut req: ApprovalRequest) {
        if self.stdin_rx.is_none() {
            self.deny_with_audit(req, DenyReason::OperatorClosed);
            return;
        }

        // Cancel-and-swap protection step 1: flush kernel TTY input queue first,
        // then drain any lines already buffered in the stdin reader channel.
        self.flusher.flush_input();
        if let Some(stdin_rx) = self.stdin_rx.as_mut() {
            while stdin_rx.try_recv().is_ok() {}
        }

        // Re-check cancellation right before displaying.
        if req.reply_tx.is_closed() || *req.cancelled.borrow_and_update() {
            return;
        }

        let safe_comm = match req.caller_comm.as_deref() {
            Some(c) => sanitize_for_terminal(c).into_string(),
            None => "<unknown>".to_owned(),
        };
        let formatted_cmd = format_command_for_prompt(&req.cwd, &req.cmd);
        self.write_raw(&format!(
            "---\nRequest #{} from pid={} uid={} gid={} comm={}\n{}\n{}",
            req.request_id,
            req.peer.pid(),
            req.peer.uid(),
            req.peer.gid(),
            safe_comm,
            formatted_cmd,
            PROMPT_LINE,
        ));

        loop {
            if !self.begin_shutdown_handled && *self.begin_shutdown_rx.borrow_and_update() {
                self.write_line(&format!(
                    "\n[rootgate] server shutting down; denying pending request #{}",
                    req.request_id
                ));
                self.deny_with_audit(req, DenyReason::ServerShuttingDown);
                self.handle_server_begin_shutdown();
                return;
            }
            if *self.stop_actor_rx.borrow_and_update() {
                self.write_line("");
                self.deny_with_audit(req, DenyReason::ServerShuttingDown);
                return;
            }
            if *req.cancelled.borrow_and_update() || req.reply_tx.is_closed() {
                self.handle_active_prompt_cancelled(req.request_id).await;
                return;
            }

            tokio::select! {
                biased;

                changed = self.begin_shutdown_rx.changed(), if !self.begin_shutdown_handled => {
                    if changed.is_err() || *self.begin_shutdown_rx.borrow_and_update() {
                        self.write_line(&format!(
                            "\n[rootgate] server shutting down; denying pending request #{}",
                            req.request_id
                        ));
                        self.deny_with_audit(req, DenyReason::ServerShuttingDown);
                        self.handle_server_begin_shutdown();
                        return;
                    }
                }
                changed = self.stop_actor_rx.changed() => {
                    if changed.is_err() || *self.stop_actor_rx.borrow_and_update() {
                        self.write_line("");
                        self.deny_with_audit(req, DenyReason::ServerShuttingDown);
                        return;
                    }
                }
                changed = req.cancelled.changed() => {
                    if changed.is_err() || *req.cancelled.borrow_and_update() {
                        self.handle_active_prompt_cancelled(req.request_id).await;
                        return;
                    }
                }
                log_opt = self.log_rx.recv(), if self.log_open => {
                    match log_opt {
                        Some(line) => self.write_raw(&format!("\n{line}\n{PROMPT_LINE}")),
                        None => self.log_open = false,
                    }
                }
                line_opt = recv_optional_stdin(&mut self.stdin_rx) => {
                    // Check cancellation once more before acting on operator input.
                    if *req.cancelled.borrow_and_update() || req.reply_tx.is_closed() {
                        self.handle_active_prompt_cancelled(req.request_id).await;
                        return;
                    }
                    match line_opt {
                        None => {
                            self.stdin_rx = None;
                            self.write_line("\n[rootgate] operator stdin closed; denying request");
                            self.deny_with_audit(req, DenyReason::OperatorClosed);
                            self.trigger_operator_shutdown(DenyReason::OperatorClosed);
                            return;
                        }
                        Some(line) => match parse_operator_reply(&line) {
                            Ok(OperatorReply::ApproveOnce) => {
                                let decision = ApprovalDecision::Approved;
                                let rec = AuditRecord::decision(
                                    SystemTime::now(),
                                    req.request_id,
                                    req.peer,
                                    decision,
                                );
                                if let Err(err) = self.audit_sink.record(&rec) {
                                    self.write_line(&format!(
                                        "[#{}] DENIED (audit_failure): {err}",
                                        req.request_id
                                    ));
                                    let _ = req
                                        .reply_tx
                                        .send(ApprovalDecision::Denied(DenyReason::AuditFailure));
                                    return;
                                }
                                let _ = req.reply_tx.send(decision);
                                return;
                            }
                            Ok(OperatorReply::Deny) => {
                                self.deny_with_audit(req, DenyReason::OperatorDenied);
                                return;
                            }
                            Ok(OperatorReply::ApproveAndAuto(dur)) => {
                                let decision = ApprovalDecision::Approved;
                                let rec = AuditRecord::decision(
                                    SystemTime::now(),
                                    req.request_id,
                                    req.peer,
                                    decision,
                                );
                                if let Err(err) = self.audit_sink.record(&rec) {
                                    self.write_line(&format!(
                                        "[#{}] DENIED (audit_failure): {err}",
                                        req.request_id
                                    ));
                                    let _ = req
                                        .reply_tx
                                        .send(ApprovalDecision::Denied(DenyReason::AuditFailure));
                                    return;
                                }
                                if let Err(err) = self.policy.enable_auto(Instant::now(), dur) {
                                    self.write_line(&format!("[rootgate] {err}"));
                                } else {
                                    self.write_line(&format!(
                                        "[rootgate] auto-approve enabled for {dur}"
                                    ));
                                    self.record_mode_changed(&format!("operator_auto -> {dur}"));
                                }
                                let _ = req.reply_tx.send(decision);
                                return;
                            }
                            Err(err) => {
                                self.write_raw(&format!("[rootgate] {err}\n{PROMPT_LINE}"));
                            }
                        },
                    }
                }
            }
        }
    }

    /// Cancel-and-swap protection step 2: after an actively displayed prompt is
    /// cancelled by its client, require an explicit empty Enter acknowledgement
    /// (discarding any type-ahead `y`/`a <dur>`) before displaying the next request.
    async fn handle_active_prompt_cancelled(&mut self, request_id: RequestId) {
        self.write_raw(&format!(
            "\n[#{request_id} cancelled by client]\n{CANCEL_ACK_PROMPT}"
        ));

        loop {
            if !self.begin_shutdown_handled && *self.begin_shutdown_rx.borrow_and_update() {
                self.write_line("");
                self.handle_server_begin_shutdown();
                return;
            }
            if self.stdin_rx.is_none() || *self.stop_actor_rx.borrow_and_update() {
                return;
            }
            tokio::select! {
                biased;

                changed = self.begin_shutdown_rx.changed(), if !self.begin_shutdown_handled => {
                    if changed.is_err() || *self.begin_shutdown_rx.borrow_and_update() {
                        self.write_line("");
                        self.handle_server_begin_shutdown();
                        return;
                    }
                }
                changed = self.stop_actor_rx.changed() => {
                    if changed.is_err() || *self.stop_actor_rx.borrow_and_update() {
                        return;
                    }
                }
                log_opt = self.log_rx.recv(), if self.log_open => {
                    match log_opt {
                        Some(line) => self.write_raw(&format!("\n{line}\n{CANCEL_ACK_PROMPT}")),
                        None => self.log_open = false,
                    }
                }
                line_opt = recv_optional_stdin(&mut self.stdin_rx) => {
                    match line_opt {
                        None => {
                            self.stdin_rx = None;
                            self.write_line("\n[rootgate] operator stdin closed; initiating shutdown");
                            self.trigger_operator_shutdown(DenyReason::OperatorClosed);
                            return;
                        }
                        Some(line) => {
                            let trimmed = line.trim_matches(|c: char| c.is_ascii_whitespace());
                            if trimmed.is_empty() {
                                return;
                            }
                            self.write_raw(&format!(
                                "[rootgate] ignored input for cancelled request #{request_id}; {CANCEL_ACK_PROMPT}"
                            ));
                        }
                    }
                }
            }
        }
    }

    fn handle_server_begin_shutdown(&mut self) {
        self.begin_shutdown_handled = true;
        if self.shutdown_reason.is_none() {
            self.shutdown_reason = Some(DenyReason::ServerShuttingDown);
        }
        let reason = self
            .shutdown_reason
            .unwrap_or(DenyReason::ServerShuttingDown);
        self.drain_queued_approvals(reason);
    }

    fn trigger_operator_shutdown(&mut self, reason: DenyReason) {
        self.shutdown_reason = Some(reason);
        let _ = self.shutdown_tx.send(true);
        self.drain_queued_approvals(reason);
    }

    fn drain_queued_approvals(&mut self, reason: DenyReason) {
        while let Ok(req) = self.approval_rx.try_recv() {
            if !req.reply_tx.is_closed() && !*req.cancelled.borrow() {
                self.deny_with_audit(req, reason);
            }
        }
    }

    fn deny_with_audit(&mut self, req: ApprovalRequest, reason: DenyReason) {
        let decision = ApprovalDecision::Denied(reason);
        let rec = AuditRecord::decision(SystemTime::now(), req.request_id, req.peer, decision);
        if let Err(err) = self.audit_sink.record(&rec) {
            self.write_line(&format!(
                "[#{}] audit write error while recording denial: {err}",
                req.request_id
            ));
        }
        let _ = req.reply_tx.send(decision);
    }

    fn record_mode_changed(&mut self, detail: &str) {
        let rec = AuditRecord::mode_changed(SystemTime::now(), detail);
        if let Err(err) = self.audit_sink.record(&rec) {
            self.write_line(&format!(
                "[rootgate] audit write error (mode_changed): {err}"
            ));
        }
    }

    fn write_line(&mut self, line: &str) {
        let _ = writeln!(self.console, "{line}");
        let _ = self.console.flush();
    }

    fn write_raw(&mut self, text: &str) {
        let _ = self.console.write_all(text.as_bytes());
        let _ = self.console.flush();
    }
}

async fn recv_optional_stdin(rx: &mut Option<mpsc::Receiver<String>>) -> Option<String> {
    match rx.as_mut() {
        Some(receiver) => receiver.recv().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::Duration;

    use crate::audit::MemoryAuditSink;
    use crate::policy::ExpiryBehavior;
    use crate::types::{AutoDuration, Gid, Pid, Uid};

    #[derive(Clone, Default)]
    struct SharedBuffer {
        buf: Arc<Mutex<Vec<u8>>>,
    }

    impl SharedBuffer {
        fn contents(&self) -> String {
            String::from_utf8_lossy(&self.buf.lock().unwrap()).into_owned()
        }
    }

    impl Write for SharedBuffer {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.buf.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn make_req(
        id: u64,
        prog: &str,
    ) -> (
        ApprovalRequest,
        oneshot::Receiver<ApprovalDecision>,
        watch::Sender<bool>,
    ) {
        let (reply_tx, reply_rx) = oneshot::channel();
        let (cancel_tx, cancelled) = watch::channel(false);
        let req = ApprovalRequest {
            request_id: RequestId::new(id),
            peer: PeerCred::new(Pid::new(1234), Uid::new(1000), Gid::new(1000)).unwrap(),
            caller_comm: Some("agent".to_owned()),
            cwd: ValidatedCwd::try_from_str("/tmp").unwrap(),
            cmd: ValidatedCommand::try_from_argv(vec![prog.to_owned()]).unwrap(),
            reply_tx,
            cancelled,
        };
        (req, reply_rx, cancel_tx)
    }

    async fn wait_for_console_contains(buf: &SharedBuffer, needle: &str) {
        for _ in 0..200 {
            if buf.contents().contains(needle) {
                return;
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!(
            "timed out waiting for console to contain {needle:?}; actual:\n{}",
            buf.contents()
        );
    }

    #[tokio::test]
    async fn serialized_prompts_and_invalid_reply_reprompts() {
        let audit = Arc::new(MemoryAuditSink::new());
        let console = SharedBuffer::default();
        let (stdin_tx, stdin_rx) = mpsc::channel(16);

        let (actor, handle, signals) = OperatorActor::new(
            ApprovalPolicy::new_manual(),
            audit.clone(),
            Box::new(console.clone()),
            Box::new(NoopFlusher),
            Some(stdin_rx),
            Arc::new(AtomicUsize::new(0)),
        );
        let actor_task = tokio::spawn(actor.run());

        let (r1, mut rx1, _c1) = make_req(1, "cmd1");
        let (r2, rx2, _c2) = make_req(2, "cmd2");
        let (r3, rx3, _c3) = make_req(3, "cmd3");
        handle.request_approval(r1).unwrap();
        handle.request_approval(r2).unwrap();
        handle.request_approval(r3).unwrap();

        wait_for_console_contains(&console, "Request #1").await;
        assert!(
            !console.contents().contains("Request #2"),
            "prompts must be strictly serialized"
        );

        // Invalid reply re-prompts without deciding #1
        stdin_tx.send("maybe\n".to_owned()).await.unwrap();
        wait_for_console_contains(&console, "unrecognized operator reply").await;
        assert!(rx1.try_recv().is_err());

        // Approve #1, deny #2 (empty Enter), approve #3
        stdin_tx.send("y\n".to_owned()).await.unwrap();
        assert_eq!(rx1.await.unwrap(), ApprovalDecision::Approved);

        wait_for_console_contains(&console, "Request #2").await;
        stdin_tx.send("\n".to_owned()).await.unwrap();
        assert_eq!(
            rx2.await.unwrap(),
            ApprovalDecision::Denied(DenyReason::OperatorDenied)
        );

        wait_for_console_contains(&console, "Request #3").await;
        stdin_tx.send("yes\n".to_owned()).await.unwrap();
        assert_eq!(rx3.await.unwrap(), ApprovalDecision::Approved);

        let _ = signals.stop_actor_tx.send(true);
        actor_task.await.unwrap();
    }

    #[tokio::test]
    async fn cancel_and_swap_regression_stale_y_cannot_approve_queued_request() {
        let audit = Arc::new(MemoryAuditSink::new());
        let console = SharedBuffer::default();
        let (stdin_tx, stdin_rx) = mpsc::channel(16);

        let (actor, handle, signals) = OperatorActor::new(
            ApprovalPolicy::new_manual(),
            audit,
            Box::new(console.clone()),
            Box::new(NoopFlusher),
            Some(stdin_rx),
            Arc::new(AtomicUsize::new(0)),
        );
        let actor_task = tokio::spawn(actor.run());

        let (r1, _rx1, cancel1) = make_req(1, "benign-cmd");
        let (r2, mut rx2, _cancel2) = make_req(2, "evil-cmd");
        handle.request_approval(r1).unwrap();
        handle.request_approval(r2).unwrap();

        // Wait for Request #1 to be displayed on the console
        wait_for_console_contains(&console, "Request #1").await;
        assert!(!console.contents().contains("Request #2"));

        // Client cancels #1 AND stale type-ahead "y\n" arrives for #1
        cancel1.send(true).unwrap();
        wait_for_console_contains(&console, "[#1 cancelled by client]").await;
        stdin_tx.send("y\n".to_owned()).await.unwrap();

        // Stale "y\n" MUST be ignored (NOT approve #2!)
        wait_for_console_contains(&console, "ignored input for cancelled request #1").await;
        assert!(
            rx2.try_recv().is_err(),
            "stale 'y' for cancelled #1 must NEVER approve queued #2"
        );
        assert!(!console.contents().contains("Request #2"));

        // Explicit empty Enter acknowledges cancellation and displays #2
        stdin_tx.send("\n".to_owned()).await.unwrap();
        wait_for_console_contains(&console, "Request #2").await;
        assert!(rx2.try_recv().is_err());

        // Fresh "y\n" now approves #2
        stdin_tx.send("y\n".to_owned()).await.unwrap();
        assert_eq!(rx2.await.unwrap(), ApprovalDecision::Approved);

        let _ = signals.stop_actor_tx.send(true);
        actor_task.await.unwrap();
    }

    #[tokio::test]
    async fn auto_reply_approves_current_and_next_and_live_revoke_restores_manual() {
        let audit = Arc::new(MemoryAuditSink::new());
        let console = SharedBuffer::default();
        let (stdin_tx, stdin_rx) = mpsc::channel(16);

        let (actor, handle, signals) = OperatorActor::new(
            ApprovalPolicy::new_manual(),
            audit,
            Box::new(console.clone()),
            Box::new(NoopFlusher),
            Some(stdin_rx),
            Arc::new(AtomicUsize::new(0)),
        );
        let actor_task = tokio::spawn(actor.run());

        // Request #1 prompted; operator types "a 5m" -> approves #1 AND enables auto
        let (r1, rx1, _c1) = make_req(1, "cmd1");
        handle.request_approval(r1).unwrap();
        wait_for_console_contains(&console, "Request #1").await;
        stdin_tx.send("a 5m\n".to_owned()).await.unwrap();
        assert_eq!(rx1.await.unwrap(), ApprovalDecision::Approved);

        // Request #2 auto-approved without prompting
        let (r2, rx2, _c2) = make_req(2, "cmd2");
        handle.request_approval(r2).unwrap();
        assert!(matches!(
            rx2.await.unwrap(),
            ApprovalDecision::AutoApproved { .. }
        ));

        // Operator revokes live with "s"
        stdin_tx.send("s\n".to_owned()).await.unwrap();
        wait_for_console_contains(&console, "auto-approve revoked").await;

        // Request #3 prompts manually again
        let (r3, rx3, _c3) = make_req(3, "cmd3");
        handle.request_approval(r3).unwrap();
        wait_for_console_contains(&console, "Request #3").await;
        stdin_tx.send("n\n".to_owned()).await.unwrap();
        assert_eq!(
            rx3.await.unwrap(),
            ApprovalDecision::Denied(DenyReason::OperatorDenied)
        );

        let _ = signals.stop_actor_tx.send(true);
        actor_task.await.unwrap();
    }

    #[tokio::test]
    async fn auto_only_expiry_rejects_requests_signals_expired_and_does_not_spin() {
        let audit = Arc::new(MemoryAuditSink::new());
        let console = SharedBuffer::default();
        // Start lease 920ms in the past with a 1s AutoDuration -> expires in ~80ms.
        let lease_start = Instant::now() - Duration::from_millis(920);
        let policy = ApprovalPolicy::new_auto(
            lease_start,
            AutoDuration::parse("1s").unwrap(),
            ExpiryBehavior::StopAccepting,
        )
        .unwrap();

        let (actor, handle, mut signals) = OperatorActor::new(
            policy,
            audit,
            Box::new(console.clone()),
            Box::new(NoopFlusher),
            None,
            Arc::new(AtomicUsize::new(0)),
        );
        let actor_task = tokio::spawn(actor.run());

        // Before expiry -> auto-approved
        let (r1, rx1, _c1) = make_req(1, "ok");
        handle.request_approval(r1).unwrap();
        assert!(matches!(
            rx1.await.unwrap(),
            ApprovalDecision::AutoApproved { .. }
        ));
        assert!(!*signals.auto_only_expired_rx.borrow());

        // Wait for real timer expiry
        tokio::time::timeout(
            Duration::from_secs(2),
            signals.auto_only_expired_rx.changed(),
        )
        .await
        .expect("auto-only timer should expire promptly")
        .unwrap();
        assert!(*signals.auto_only_expired_rx.borrow());

        // Post-expiry requests are rejected with AutoWindowExpired
        let (r2, rx2, _c2) = make_req(2, "late");
        handle.request_approval(r2).unwrap();
        assert_eq!(
            rx2.await.unwrap(),
            ApprovalDecision::Denied(DenyReason::AutoWindowExpired)
        );

        // Give the actor a brief window to prove next_expiry() == None does not spin-loop
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            console
                .contents()
                .matches("auto-only window expired")
                .count(),
            1,
            "expiry handler must fire exactly once without spinning"
        );

        // Background completion logs still flush after expiry while draining
        handle.log_event("[#1] completed exited(0)".to_owned());
        let _ = signals.stop_actor_tx.send(true);
        actor_task.await.unwrap();
        assert!(console.contents().contains("[#1] completed exited(0)"));
    }

    #[tokio::test]
    async fn audit_write_failure_fails_closed_with_audit_failure() {
        let audit = Arc::new(MemoryAuditSink::new());
        let console = SharedBuffer::default();
        let (stdin_tx, stdin_rx) = mpsc::channel(16);

        let (actor, handle, signals) = OperatorActor::new(
            ApprovalPolicy::new_manual(),
            audit.clone(),
            Box::new(console.clone()),
            Box::new(NoopFlusher),
            Some(stdin_rx),
            Arc::new(AtomicUsize::new(0)),
        );
        let actor_task = tokio::spawn(actor.run());

        // Let `requested` succeed, then inject failure right before operator approves (`decision`)
        let (r1, rx1, _c1) = make_req(1, "dangerous");
        handle.request_approval(r1).unwrap();
        wait_for_console_contains(&console, "Request #1").await;

        audit.inject_failure();
        stdin_tx.send("y\n".to_owned()).await.unwrap();
        assert_eq!(
            rx1.await.unwrap(),
            ApprovalDecision::Denied(DenyReason::AuditFailure)
        );
        assert!(audit.is_poisoned());

        let _ = signals.stop_actor_tx.send(true);
        actor_task.await.unwrap();
    }

    #[tokio::test]
    async fn background_log_during_active_prompt_reprints_prompt_cleanly() {
        let audit = Arc::new(MemoryAuditSink::new());
        let console = SharedBuffer::default();
        let (stdin_tx, stdin_rx) = mpsc::channel(16);

        let (actor, handle, signals) = OperatorActor::new(
            ApprovalPolicy::new_manual(),
            audit,
            Box::new(console.clone()),
            Box::new(NoopFlusher),
            Some(stdin_rx),
            Arc::new(AtomicUsize::new(0)),
        );
        let actor_task = tokio::spawn(actor.run());

        let (r1, rx1, _c1) = make_req(1, "cmd1");
        handle.request_approval(r1).unwrap();
        wait_for_console_contains(&console, PROMPT_LINE).await;

        handle.log_event("[bg] previous command finished".to_owned());
        wait_for_console_contains(&console, "[bg] previous command finished").await;
        let out = console.contents();
        assert!(
            out.ends_with(PROMPT_LINE),
            "active prompt should be reprinted after background log; got:\n{out}"
        );

        stdin_tx.send("y\n".to_owned()).await.unwrap();
        assert_eq!(rx1.await.unwrap(), ApprovalDecision::Approved);

        let _ = signals.stop_actor_tx.send(true);
        actor_task.await.unwrap();
    }

    #[tokio::test]
    async fn queue_full_fails_closed_and_stdin_eof_triggers_shutdown() {
        let audit = Arc::new(MemoryAuditSink::new());
        let console = SharedBuffer::default();
        let (stdin_tx, stdin_rx) = mpsc::channel(16);

        let (actor, handle, mut signals) = OperatorActor::new(
            ApprovalPolicy::new_manual(),
            audit,
            Box::new(console.clone()),
            Box::new(NoopFlusher),
            Some(stdin_rx),
            Arc::new(AtomicUsize::new(0)),
        );

        // Fill the bounded queue BEFORE starting actor so capacity is deterministic
        let mut receivers = Vec::new();
        let mut cancels = Vec::new();
        for i in 1..=(MAX_PENDING_PROMPTS as u64) {
            let (req, rx, cancel) = make_req(i, "queued");
            handle.request_approval(req).unwrap();
            receivers.push(rx);
            cancels.push(cancel);
        }
        let (overflow_req, _rx_over, _c_over) = make_req(999, "overflow");
        assert_eq!(
            handle.request_approval(overflow_req),
            Err(DenyReason::QueueFull)
        );

        let actor_task = tokio::spawn(actor.run());
        wait_for_console_contains(&console, "Request #1").await;

        // Closing operator stdin (EOF) denies active + queued prompts with OperatorClosed and signals shutdown
        drop(stdin_tx);
        signals.shutdown_rx.changed().await.unwrap();
        assert!(*signals.shutdown_rx.borrow());

        for rx in receivers {
            assert_eq!(
                rx.await.unwrap(),
                ApprovalDecision::Denied(DenyReason::OperatorClosed)
            );
        }

        let _ = signals.stop_actor_tx.send(true);
        actor_task.await.unwrap();
    }

    #[tokio::test]
    async fn dropping_operator_handle_during_active_prompt_does_not_starve_stdin() {
        let audit = Arc::new(MemoryAuditSink::new());
        let console = SharedBuffer::default();
        let (stdin_tx, stdin_rx) = mpsc::channel(16);

        let (actor, handle, signals) = OperatorActor::new(
            ApprovalPolicy::new_manual(),
            audit,
            Box::new(console.clone()),
            Box::new(NoopFlusher),
            Some(stdin_rx),
            Arc::new(AtomicUsize::new(0)),
        );
        let actor_task = tokio::spawn(actor.run());

        let (r1, rx1, _c1) = make_req(1, "cmd1");
        handle.request_approval(r1).unwrap();
        wait_for_console_contains(&console, "Request #1").await;

        // Drop the sole OperatorHandle (closing log_rx) while prompt is active.
        drop(handle);
        tokio::task::yield_now().await;

        stdin_tx.send("y\n".to_owned()).await.unwrap();
        let decision = tokio::time::timeout(Duration::from_secs(2), rx1)
            .await
            .expect("stdin must not be starved after log_rx closes")
            .unwrap();
        assert_eq!(decision, ApprovalDecision::Approved);

        let _ = signals.stop_actor_tx.send(true);
        actor_task.await.unwrap();
    }

    #[tokio::test]
    async fn request_arriving_on_expired_lease_emits_mode_changed_for_both_behaviors() {
        use crate::audit::AuditEventKind;

        // Case A: RevertToManual already expired when request arrives
        let audit = Arc::new(MemoryAuditSink::new());
        let console = SharedBuffer::default();
        let (stdin_tx, stdin_rx) = mpsc::channel(16);
        let expired_start = Instant::now() - Duration::from_secs(5);
        let policy = ApprovalPolicy::new_auto(
            expired_start,
            AutoDuration::parse("1s").unwrap(),
            ExpiryBehavior::RevertToManual,
        )
        .unwrap();

        let (actor, handle, signals) = OperatorActor::new(
            policy,
            audit.clone(),
            Box::new(console.clone()),
            Box::new(NoopFlusher),
            Some(stdin_rx),
            Arc::new(AtomicUsize::new(0)),
        );
        // Enqueue request BEFORE spawning actor so request path can race/observe expired lease
        let (r1, rx1, _c1) = make_req(1, "after-revert");
        handle.request_approval(r1).unwrap();

        let actor_task = tokio::spawn(actor.run());
        wait_for_console_contains(&console, "Request #1").await;
        assert!(console.contents().contains("reverted to manual mode"));

        stdin_tx.send("y\n".to_owned()).await.unwrap();
        assert_eq!(rx1.await.unwrap(), ApprovalDecision::Approved);

        let _ = signals.stop_actor_tx.send(true);
        actor_task.await.unwrap();

        let mode_changes: Vec<_> = audit
            .records()
            .into_iter()
            .filter(|r| r.event == AuditEventKind::ModeChanged)
            .collect();
        assert_eq!(mode_changes.len(), 1);
        assert_eq!(
            mode_changes[0].detail.as_deref(),
            Some("auto_expired -> manual")
        );

        // Case B: StopAccepting already expired when requests are already queued
        let audit = Arc::new(MemoryAuditSink::new());
        let console = SharedBuffer::default();
        let policy = ApprovalPolicy::new_auto(
            expired_start,
            AutoDuration::parse("1s").unwrap(),
            ExpiryBehavior::StopAccepting,
        )
        .unwrap();

        let (actor, handle, signals) = OperatorActor::new(
            policy,
            audit.clone(),
            Box::new(console.clone()),
            Box::new(NoopFlusher),
            None,
            Arc::new(AtomicUsize::new(0)),
        );
        let (r1, rx1, _c1) = make_req(1, "late1");
        let (r2, rx2, _c2) = make_req(2, "late2");
        handle.request_approval(r1).unwrap();
        handle.request_approval(r2).unwrap();

        let actor_task = tokio::spawn(actor.run());
        assert_eq!(
            rx1.await.unwrap(),
            ApprovalDecision::Denied(DenyReason::AutoWindowExpired)
        );
        assert_eq!(
            rx2.await.unwrap(),
            ApprovalDecision::Denied(DenyReason::AutoWindowExpired)
        );
        assert!(*signals.auto_only_expired_rx.borrow());

        let _ = signals.stop_actor_tx.send(true);
        actor_task.await.unwrap();

        let mode_changes: Vec<_> = audit
            .records()
            .into_iter()
            .filter(|r| r.event == AuditEventKind::ModeChanged)
            .collect();
        assert_eq!(mode_changes.len(), 1);
        assert_eq!(
            mode_changes[0].detail.as_deref(),
            Some("auto_only_expired -> stopped")
        );
    }
}
