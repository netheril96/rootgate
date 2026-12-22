//! Broker server loop: socket accept, concurrency limiting, `SO_PEERCRED` auth,
//! session state machine, graceful drain, and double-`SIGINT` kill escalation.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use rustix::fs::{Mode, OFlags};
use thiserror::Error;
use tokio::net::UnixStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use crate::audit::{AuditRecord, AuditSink};
use crate::executor::{CancelMode, CommandExecutor};
use crate::operator::{ApprovalRequest, OperatorActor, OperatorHandle, TtyInputFlusher};
use crate::policy::ApprovalPolicy;
use crate::protocol::{
    ClientControlFrame, ServerFrame, read_client_control_frame, recv_exec_request,
    write_server_frame,
};
use crate::socket::{
    AuthError, PeerVerifier, SocketError, SocketOwnershipPolicy, bind_unix_listener,
};
use crate::types::{ApprovalDecision, CancelGrace, DenyReason, Pid, RequestId, Uid};

/// Maximum concurrent client sessions allowed simultaneously.
pub const MAX_CONCURRENT_SESSIONS: usize = 32;
/// Maximum time allowed for a newly accepted client to send its initial `ExecRequest`.
pub const DEFAULT_REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(5);

const ERROR_WRITE_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_COMM_BYTES: u64 = 256;

/// Server-wide shutdown signal state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownMode {
    None,
    Graceful,
    ImmediateKill,
}

impl From<ShutdownMode> for CancelMode {
    fn from(mode: ShutdownMode) -> Self {
        match mode {
            ShutdownMode::None => Self::None,
            ShutdownMode::Graceful => Self::Graceful,
            ShutdownMode::ImmediateKill => Self::ImmediateKill,
        }
    }
}

/// Configuration for `run_server`.
pub struct ServerConfig {
    pub socket_path: PathBuf,
    pub ownership: SocketOwnershipPolicy,
    pub allowed_uid: Uid,
    pub initial_policy: ApprovalPolicy,
    pub cancel_grace: CancelGrace,
    pub max_concurrent_sessions: usize,
    pub request_read_timeout: Duration,
}

/// Injected runtime dependencies for decoupled testing and production wiring.
pub struct ServerRuntimeDeps {
    pub peer_verifier: Arc<dyn PeerVerifier>,
    pub executor: Arc<dyn CommandExecutor>,
    pub audit_sink: Arc<dyn AuditSink>,
    pub console_out: Box<dyn Write + Send>,
    pub tty_flusher: Box<dyn TtyInputFlusher + Send>,
    pub stdin_rx: Option<mpsc::Receiver<String>>,
    pub shutdown_rx: watch::Receiver<ShutdownMode>,
    pub ready_tx: Option<oneshot::Sender<()>>,
}

/// Errors starting the broker server.
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("failed to bind broker socket: {0}")]
    Bind(#[from] SocketError),
}

struct ActiveCommandGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveCommandGuard {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self { counter }
    }
}

impl Drop for ActiveCommandGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

struct SessionContext {
    peer_verifier: Arc<dyn PeerVerifier>,
    executor: Arc<dyn CommandExecutor>,
    audit_sink: Arc<dyn AuditSink>,
    operator: OperatorHandle,
    next_request_id: Arc<AtomicU64>,
    active_commands: Arc<AtomicUsize>,
    cancel_grace: CancelGrace,
    request_read_timeout: Duration,
}

/// Bind the Unix socket, run the operator console actor, accept and verify
/// connections concurrently, and cleanly drain or cancel sessions on shutdown.
pub async fn run_server(
    config: ServerConfig,
    mut deps: ServerRuntimeDeps,
) -> Result<(), ServerError> {
    let (listener, _socket_guard) = bind_unix_listener(&config.socket_path, config.ownership)?;
    if let Some(ready_tx) = deps.ready_tx.take() {
        let _ = ready_tx.send(());
    }

    let active_commands = Arc::new(AtomicUsize::new(0));
    let initial_summary = config.initial_policy.mode_summary(Instant::now());
    let (actor, operator_handle, mut operator_signals) = OperatorActor::new(
        config.initial_policy,
        Arc::clone(&deps.audit_sink),
        deps.console_out,
        deps.tty_flusher,
        deps.stdin_rx,
        Arc::clone(&active_commands),
    );
    let actor_task = tokio::spawn(actor.run());

    operator_handle.log_event(format!(
        "[rootgate] listening on {} (allowed_uid={}, mode={initial_summary})",
        config.socket_path.display(),
        config.allowed_uid,
    ));

    let semaphore = Arc::new(Semaphore::new(config.max_concurrent_sessions.max(1)));
    let (session_cancel_tx, session_cancel_rx) = watch::channel(CancelMode::None);
    let ctx = Arc::new(SessionContext {
        peer_verifier: deps.peer_verifier,
        executor: deps.executor,
        audit_sink: deps.audit_sink,
        operator: operator_handle.clone(),
        next_request_id: Arc::new(AtomicU64::new(1)),
        active_commands,
        cancel_grace: config.cancel_grace,
        request_read_timeout: config.request_read_timeout,
    });

    let mut sessions: JoinSet<()> = JoinSet::new();
    let mut shutdown_rx = deps.shutdown_rx;
    let mut shutdown_watch_open = true;
    let mut operator_shutdown_open = true;
    let mut auto_only_watch_open = true;

    enum StopReason {
        AutoOnlyExpired,
        Signal(ShutdownMode),
        OperatorShutdown,
    }

    let stop_reason = loop {
        let initial_shutdown = *shutdown_rx.borrow_and_update();
        if initial_shutdown != ShutdownMode::None {
            break StopReason::Signal(initial_shutdown);
        }
        if *operator_signals.shutdown_rx.borrow_and_update() {
            break StopReason::OperatorShutdown;
        }
        if *operator_signals.auto_only_expired_rx.borrow_and_update() {
            break StopReason::AutoOnlyExpired;
        }

        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _addr)) => {
                        match Arc::clone(&semaphore).try_acquire_owned() {
                            Ok(permit) => {
                                let session_ctx = Arc::clone(&ctx);
                                let cancel_rx = session_cancel_rx.clone();
                                sessions.spawn(async move {
                                    handle_session(stream, permit, session_ctx, cancel_rx).await;
                                });
                            }
                            Err(_) => {
                                tokio::spawn(async move {
                                    let (_r, mut w) = stream.into_split();
                                    let _ = send_error_frame(&mut w, "too many concurrent sessions").await;
                                });
                            }
                        }
                    }
                    Err(err) => {
                        operator_handle.log_event(format!("[rootgate] accept error: {err}"));
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
            Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
            changed = shutdown_rx.changed(), if shutdown_watch_open => {
                match changed {
                    Ok(()) => {
                        let mode = *shutdown_rx.borrow_and_update();
                        if mode != ShutdownMode::None {
                            break StopReason::Signal(mode);
                        }
                    }
                    Err(_) => shutdown_watch_open = false,
                }
            }
            changed = operator_signals.shutdown_rx.changed(), if operator_shutdown_open => {
                match changed {
                    Ok(()) => {
                        if *operator_signals.shutdown_rx.borrow_and_update() {
                            break StopReason::OperatorShutdown;
                        }
                    }
                    Err(_) => operator_shutdown_open = false,
                }
            }
            changed = operator_signals.auto_only_expired_rx.changed(), if auto_only_watch_open => {
                match changed {
                    Ok(()) => {
                        if *operator_signals.auto_only_expired_rx.borrow_and_update() {
                            break StopReason::AutoOnlyExpired;
                        }
                    }
                    Err(_) => auto_only_watch_open = false,
                }
            }
        }
    };

    // Stop accepting new connections immediately.
    drop(listener);

    match stop_reason {
        StopReason::AutoOnlyExpired => {
            // Drain in-flight approved commands without cancelling them unless a
            // shutdown signal arrives during draining.
        }
        StopReason::Signal(mode) => {
            let _ = operator_signals.begin_shutdown_tx.send(true);
            upgrade_cancel(&session_cancel_tx, CancelMode::from(mode));
        }
        StopReason::OperatorShutdown => {
            upgrade_cancel(&session_cancel_tx, CancelMode::Graceful);
        }
    }

    // Drain active sessions while continuing to forward signal escalations (e.g. second SIGINT -> SIGKILL).
    while !sessions.is_empty() {
        tokio::select! {
            _ = sessions.join_next() => {}
            changed = shutdown_rx.changed(), if shutdown_watch_open => {
                match changed {
                    Ok(()) => {
                        let mode = *shutdown_rx.borrow_and_update();
                        if mode != ShutdownMode::None {
                            let _ = operator_signals.begin_shutdown_tx.send(true);
                            upgrade_cancel(&session_cancel_tx, CancelMode::from(mode));
                        }
                    }
                    Err(_) => shutdown_watch_open = false,
                }
            }
        }
    }

    // Flush remaining operator console output and stop the actor before unlinking socket.
    drop(ctx);
    drop(operator_handle);
    let _ = operator_signals.stop_actor_tx.send(true);
    let _ = actor_task.await;
    Ok(())
}

async fn handle_session(
    stream: UnixStream,
    _permit: OwnedSemaphorePermit,
    ctx: Arc<SessionContext>,
    mut session_cancel_rx: watch::Receiver<CancelMode>,
) {
    // 1. Verify SO_PEERCRED BEFORE reading any bytes from the socket.
    let peer = match ctx.peer_verifier.verify(&stream) {
        Ok(peer) => peer,
        Err(err) => {
            let peer_opt = match &err {
                AuthError::UnauthorizedUid { peer, .. } => Some(*peer),
                _ => None,
            };
            let rec = AuditRecord::auth_rejected(SystemTime::now(), peer_opt, err.to_string());
            if let Err(audit_err) = ctx.audit_sink.record(&rec) {
                ctx.operator.log_event(format!(
                    "[rootgate] audit write error (auth_rejected): {audit_err}"
                ));
            }
            ctx.operator
                .log_event(format!("[rootgate] rejected unauthorized peer: {err}"));
            return;
        }
    };

    // 2. State 1 (AwaitingRequest): read ExecRequest + 3 SCM_RIGHTS FDs within timeout,
    // aborting promptly if server shutdown begins.
    if *session_cancel_rx.borrow_and_update() != CancelMode::None {
        let (_r, mut w) = stream.into_split();
        let _ = send_error_frame(&mut w, "server shutting down").await;
        return;
    }
    let (exec_req, stdio) = tokio::select! {
        res = timeout(ctx.request_read_timeout, recv_exec_request(&stream)) => match res {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                let (_r, mut w) = stream.into_split();
                let _ = send_error_frame(&mut w, &format!("invalid request: {err}")).await;
                return;
            }
            Err(_) => {
                let (_r, mut w) = stream.into_split();
                let _ = send_error_frame(&mut w, "timed out waiting for exec request").await;
                return;
            }
        },
        _ = wait_for_server_cancel(&mut session_cancel_rx) => {
            let (_r, mut w) = stream.into_split();
            let _ = send_error_frame(&mut w, "server shutting down").await;
            return;
        }
    };

    let caller_comm = read_proc_comm(peer.pid());
    let request_id = RequestId::new(ctx.next_request_id.fetch_add(1, Ordering::Relaxed));
    let (mut read_half, mut write_half) = stream.into_split();

    // 3. State 2 (AwaitingApproval): submit to OperatorActor and monitor client control channel.
    let (reply_tx, mut reply_rx) = oneshot::channel();
    let (cancelled_tx, cancelled_rx) = watch::channel(false);

    let approval_req = ApprovalRequest {
        request_id,
        peer,
        caller_comm,
        cwd: exec_req.cwd.clone(),
        cmd: exec_req.cmd.clone(),
        reply_tx,
        cancelled: cancelled_rx,
    };

    if let Err(deny_reason) = ctx.operator.request_approval(approval_req) {
        drop(stdio);
        let rec = AuditRecord::decision(
            SystemTime::now(),
            request_id,
            peer,
            ApprovalDecision::Denied(deny_reason),
        );
        let _ = ctx.audit_sink.record(&rec);
        let _ = timeout(
            ERROR_WRITE_TIMEOUT,
            write_server_frame(
                &mut write_half,
                &ServerFrame::Denied {
                    request_id,
                    reason: deny_reason,
                },
            ),
        )
        .await;
        return;
    }

    let decision = tokio::select! {
        biased;

        reply = &mut reply_rx => {
            match reply {
                Ok(dec) => dec,
                Err(_) => ApprovalDecision::Denied(DenyReason::ServerShuttingDown),
            }
        }
        frame_res = read_client_control_frame(&mut read_half) => {
            let _ = cancelled_tx.send(true);
            drop(stdio);
            match frame_res {
                Ok(Some(ClientControlFrame::Cancel)) | Ok(None) => {}
                Err(err) => {
                    let _ = send_error_frame(&mut write_half, &format!("protocol error: {err}")).await;
                }
            }
            return;
        }
    };

    let auto_approved = match decision {
        ApprovalDecision::Approved => false,
        ApprovalDecision::AutoApproved { .. } => true,
        ApprovalDecision::Denied(reason) => {
            drop(stdio);
            let _ = timeout(
                ERROR_WRITE_TIMEOUT,
                write_server_frame(&mut write_half, &ServerFrame::Denied { request_id, reason }),
            )
            .await;
            return;
        }
    };

    if write_server_frame(
        &mut write_half,
        &ServerFrame::Accepted {
            request_id,
            auto_approved,
        },
    )
    .await
    .is_err()
    {
        drop(stdio);
        return;
    }

    // 4. State 3 (Executing): run command with process-group cancellation bridged
    // from both the client control channel and server-wide shutdown signals.
    let _active_guard = ActiveCommandGuard::new(Arc::clone(&ctx.active_commands));
    let initial_cancel = *session_cancel_rx.borrow_and_update();
    let (cmd_cancel_tx, cmd_cancel_rx) = watch::channel(initial_cancel);
    let started_at = Instant::now();

    let mut exec_fut = ctx.executor.execute(
        exec_req.cwd,
        exec_req.cmd,
        stdio,
        cmd_cancel_rx,
        ctx.cancel_grace,
    );
    let mut client_watch_open = true;
    let mut server_cancel_open = true;
    let mut protocol_error_msg: Option<String> = None;

    let exec_result = loop {
        tokio::select! {
            res = &mut exec_fut => break res,
            frame_res = read_client_control_frame(&mut read_half), if client_watch_open => {
                client_watch_open = false;
                match frame_res {
                    Ok(Some(ClientControlFrame::Cancel)) | Ok(None) => {
                        upgrade_cancel(&cmd_cancel_tx, CancelMode::Graceful);
                    }
                    Err(err) => {
                        protocol_error_msg = Some(format!("protocol error: {err}"));
                        upgrade_cancel(&cmd_cancel_tx, CancelMode::Graceful);
                    }
                }
            }
            changed = session_cancel_rx.changed(), if server_cancel_open => {
                match changed {
                    Ok(()) => {
                        let mode = *session_cancel_rx.borrow_and_update();
                        if mode != CancelMode::None {
                            upgrade_cancel(&cmd_cancel_tx, mode);
                        }
                    }
                    Err(_) => server_cancel_open = false,
                }
            }
        }
    };

    let duration_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
    match exec_result {
        Ok(outcome) => {
            let rec =
                AuditRecord::completed(SystemTime::now(), request_id, peer, outcome, duration_ms);
            if let Err(err) = ctx.audit_sink.record(&rec) {
                ctx.operator.log_event(format!(
                    "[#{request_id}] audit write error (completed): {err}"
                ));
            }
            ctx.operator.log_event(format!(
                "[#{request_id}] completed: {outcome} ({duration_ms}ms)"
            ));
            if let Some(msg) = protocol_error_msg {
                let _ = send_error_frame(&mut write_half, &msg).await;
            } else {
                let _ = timeout(
                    ERROR_WRITE_TIMEOUT,
                    write_server_frame(&mut write_half, &ServerFrame::Exited(outcome)),
                )
                .await;
            }
        }
        Err(err) => {
            ctx.operator
                .log_event(format!("[#{request_id}] execution error: {err}"));
            let _ = send_error_frame(&mut write_half, &format!("execution failed: {err}")).await;
        }
    }
}

async fn wait_for_server_cancel(rx: &mut watch::Receiver<CancelMode>) {
    loop {
        if *rx.borrow_and_update() != CancelMode::None {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

fn upgrade_cancel(tx: &watch::Sender<CancelMode>, requested: CancelMode) {
    tx.send_if_modified(|current| {
        let next = match (*current, requested) {
            (CancelMode::ImmediateKill, _) | (_, CancelMode::ImmediateKill) => {
                CancelMode::ImmediateKill
            }
            (CancelMode::Graceful, _) | (_, CancelMode::Graceful) => CancelMode::Graceful,
            (CancelMode::None, CancelMode::None) => CancelMode::None,
        };
        if *current != next {
            *current = next;
            true
        } else {
            false
        }
    });
}

async fn send_error_frame(
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    message: &str,
) -> Result<(), ()> {
    timeout(
        ERROR_WRITE_TIMEOUT,
        write_server_frame(
            writer,
            &ServerFrame::Error {
                message: message.to_owned(),
            },
        ),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())
}

fn read_proc_comm(pid: Pid) -> Option<String> {
    let path = format!("/proc/{}/comm", pid.as_raw());
    let fd = rustix::fs::open(path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).ok()?;
    let file = std::fs::File::from(fd);
    let mut buf = Vec::with_capacity(64);
    file.take(MAX_COMM_BYTES).read_to_end(&mut buf).ok()?;
    while matches!(buf.last(), Some(b'\n' | b'\r' | b'\0')) {
        buf.pop();
    }
    if buf.is_empty() {
        return None;
    }
    String::from_utf8(buf).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_cancel_is_strictly_monotonic() {
        let (tx, rx) = watch::channel(CancelMode::None);
        upgrade_cancel(&tx, CancelMode::None);
        assert_eq!(*rx.borrow(), CancelMode::None);

        upgrade_cancel(&tx, CancelMode::Graceful);
        assert_eq!(*rx.borrow(), CancelMode::Graceful);

        // Cannot downgrade Graceful -> None
        upgrade_cancel(&tx, CancelMode::None);
        assert_eq!(*rx.borrow(), CancelMode::Graceful);

        upgrade_cancel(&tx, CancelMode::ImmediateKill);
        assert_eq!(*rx.borrow(), CancelMode::ImmediateKill);

        // Cannot downgrade ImmediateKill -> Graceful
        upgrade_cancel(&tx, CancelMode::Graceful);
        assert_eq!(*rx.borrow(), CancelMode::ImmediateKill);
    }

    #[test]
    fn read_proc_comm_reads_current_process_and_fails_open_on_missing_pid() {
        let my_pid = Pid::new(rustix::process::getpid().as_raw_pid());
        let comm = read_proc_comm(my_pid);
        assert!(
            comm.as_deref().is_some_and(|s| !s.is_empty()),
            "expected non-empty comm for self pid"
        );
        // Non-existent PID fails open to None
        assert_eq!(read_proc_comm(Pid::new(i32::MAX)), None);
    }

    #[tokio::test]
    async fn server_shutdown_during_active_prompt_exits_cleanly_without_deadlock() {
        use std::os::fd::AsFd;
        use std::sync::Mutex;
        use tempfile::TempDir;

        use crate::audit::{AuditEventKind, MemoryAuditSink};
        use crate::executor::OsCommandExecutor;
        use crate::operator::NoopFlusher;
        use crate::protocol::{ExecRequest, read_server_frame, send_exec_request};
        use crate::socket::SoPeerCredVerifier;
        use crate::types::{ValidatedCommand, ValidatedCwd};

        #[derive(Clone, Default)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);
        impl Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let base = TempDir::new().unwrap();
        let sock_path = base.path().join("run").join("sock");
        let my_uid = Uid::new(rustix::process::geteuid().as_raw());

        let audit = Arc::new(MemoryAuditSink::new());
        let console = SharedBuf::default();
        let (stdin_tx, stdin_rx) = mpsc::channel::<String>(8);
        let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownMode::None);
        let (ready_tx, ready_rx) = oneshot::channel();

        let config = ServerConfig {
            socket_path: sock_path.clone(),
            ownership: SocketOwnershipPolicy::CurrentUserOnly,
            allowed_uid: my_uid,
            initial_policy: ApprovalPolicy::new_manual(),
            cancel_grace: CancelGrace::parse("2s").unwrap(),
            max_concurrent_sessions: MAX_CONCURRENT_SESSIONS,
            request_read_timeout: DEFAULT_REQUEST_READ_TIMEOUT,
        };
        let deps = ServerRuntimeDeps {
            peer_verifier: Arc::new(SoPeerCredVerifier::new(my_uid)),
            executor: Arc::new(OsCommandExecutor),
            audit_sink: audit.clone(),
            console_out: Box::new(console.clone()),
            tty_flusher: Box::new(NoopFlusher),
            stdin_rx: Some(stdin_rx),
            shutdown_rx,
            ready_tx: Some(ready_tx),
        };

        let server_task = tokio::spawn(run_server(config, deps));
        ready_rx.await.unwrap();

        // Connect a client that will block in AwaitingApproval (nobody answers stdin_tx)
        let mut client = UnixStream::connect(&sock_path).await.unwrap();
        let dev_null_r =
            rustix::fs::open("/dev/null", OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let dev_null_w1 =
            rustix::fs::open("/dev/null", OFlags::WRONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let dev_null_w2 =
            rustix::fs::open("/dev/null", OFlags::WRONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let req = ExecRequest {
            cwd: ValidatedCwd::try_from_str("/tmp").unwrap(),
            cmd: ValidatedCommand::try_from_argv(vec!["/bin/true".to_owned()]).unwrap(),
        };
        send_exec_request(
            &client,
            &req,
            [dev_null_r.as_fd(), dev_null_w1.as_fd(), dev_null_w2.as_fd()],
        )
        .await
        .unwrap();

        // Wait until the prompt is actually displayed before triggering shutdown
        for _ in 0..200 {
            let text = String::from_utf8_lossy(&console.0.lock().unwrap()).into_owned();
            if text.contains("Request #1") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        shutdown_tx.send(ShutdownMode::Graceful).unwrap();

        // Client receives Denied(ServerShuttingDown) and server exits promptly even while stdin_tx is open
        let frame = timeout(Duration::from_secs(2), read_server_frame(&mut client))
            .await
            .expect("client must not hang on server shutdown during active prompt")
            .unwrap()
            .unwrap();
        assert!(matches!(
            frame,
            ServerFrame::Denied {
                reason: DenyReason::ServerShuttingDown,
                ..
            }
        ));

        timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server must exit cleanly without waiting for operator stdin")
            .unwrap()
            .unwrap();
        drop(stdin_tx);

        // Verify clean shutdown UX (no bogus client-cancel message) and single decision audit record
        let console_out = String::from_utf8_lossy(&console.0.lock().unwrap()).into_owned();
        assert!(
            !console_out.contains("cancelled by client"),
            "server shutdown must not print 'cancelled by client':\n{console_out}"
        );
        let decisions: Vec<_> = audit
            .records()
            .into_iter()
            .filter(|r| r.event == AuditEventKind::Decision)
            .collect();
        assert_eq!(
            decisions.len(),
            1,
            "expected exactly one decision audit record, got {decisions:?}"
        );
        assert_eq!(decisions[0].decision.as_deref(), Some("denied"));
        assert_eq!(decisions[0].reason.as_deref(), Some("server_shutting_down"));
    }
}
