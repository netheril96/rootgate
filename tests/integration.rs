#![forbid(unsafe_code)]

use std::io::{self, BufRead, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustix::process::{Pid as RustixPid, Signal};
use tempfile::TempDir;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, sleep, timeout};

use rootgate::audit::{AuditEventKind, AuditSink, JsonlFileSink, MemoryAuditSink};
use rootgate::executor::OsCommandExecutor;
use rootgate::operator::NoopFlusher;
use rootgate::policy::{ApprovalPolicy, ExpiryBehavior};
use rootgate::server::{
    DEFAULT_REQUEST_READ_TIMEOUT, MAX_CONCURRENT_SESSIONS, ServerConfig, ServerRuntimeDeps,
    ShutdownMode, run_server,
};
use rootgate::socket::{SoPeerCredVerifier, SocketOwnershipPolicy};
use rootgate::types::{AutoDuration, CancelGrace, Uid};

const BIN: &str = env!("CARGO_BIN_EXE_rootgate");

#[derive(Clone, Default)]
struct SharedConsole {
    buf: Arc<Mutex<Vec<u8>>>,
}

impl SharedConsole {
    fn contents(&self) -> String {
        String::from_utf8_lossy(&self.buf.lock().unwrap()).into_owned()
    }
}

impl Write for SharedConsole {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

async fn wait_for_console_contains(console: &SharedConsole, needle: &str) {
    for _ in 0..400 {
        if console.contents().contains(needle) {
            return;
        }
        sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "timed out waiting for console to contain {needle:?}; actual:\n{}",
        console.contents()
    );
}

struct TestServer {
    sock_path: PathBuf,
    console: SharedConsole,
    stdin_tx: Option<mpsc::Sender<String>>,
    shutdown_tx: watch::Sender<ShutdownMode>,
    task: tokio::task::JoinHandle<Result<(), rootgate::server::ServerError>>,
}

async fn start_test_server(
    sock_path: PathBuf,
    allowed_uid: Uid,
    policy: ApprovalPolicy,
    audit_sink: Arc<dyn AuditSink>,
    interactive: bool,
    cancel_grace: CancelGrace,
) -> TestServer {
    let console = SharedConsole::default();
    let (stdin_tx, stdin_rx) = if interactive {
        let (tx, rx) = mpsc::channel(32);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };
    let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownMode::None);
    let (ready_tx, ready_rx) = oneshot::channel();

    let config = ServerConfig {
        socket_path: sock_path.clone(),
        ownership: SocketOwnershipPolicy::CurrentUserOnly,
        allowed_uid,
        initial_policy: policy,
        cancel_grace,
        max_concurrent_sessions: MAX_CONCURRENT_SESSIONS,
        request_read_timeout: DEFAULT_REQUEST_READ_TIMEOUT,
    };
    let deps = ServerRuntimeDeps {
        peer_verifier: Arc::new(SoPeerCredVerifier::new(allowed_uid)),
        executor: Arc::new(OsCommandExecutor),
        audit_sink,
        console_out: Box::new(console.clone()),
        tty_flusher: Box::new(NoopFlusher),
        stdin_rx,
        shutdown_rx,
        ready_tx: Some(ready_tx),
    };

    let task = tokio::spawn(run_server(config, deps));
    ready_rx.await.expect("server failed to bind socket");

    TestServer {
        sock_path,
        console,
        stdin_tx,
        shutdown_tx,
        task,
    }
}

#[test]
fn serve_fail_fast_non_root_and_cli_conflicts() {
    // 1. Non-root invocation fails fast with root error; root non-TTY invocation fails fast with TTY error
    if !rustix::process::geteuid().is_root() {
        let out = Command::new(BIN)
            .args(["serve", "--allow-uid", "1000", "--auto-only", "5m"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!out.status.success(), "serve must fail when not root");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("root"),
            "expected root error message, got: {stderr}"
        );
    } else {
        let out = Command::new(BIN)
            .args(["serve", "--allow-uid", "1000"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "interactive serve must fail without a TTY"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("TTY"),
            "expected TTY error message, got: {stderr}"
        );
    }

    // 2. Conflicting --auto and --auto-only flags fail fast (clap exit 2)
    let out = Command::new(BIN)
        .args(["serve", "--auto", "5m", "--auto-only", "5m"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    // 3. Empty `rootgate run` fails fast (clap exit 2)
    let out = Command::new(BIN).args(["run"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[tokio::test]
async fn run_manual_approve_deny_binary_io_spaces_and_jsonl_audit() {
    let base = TempDir::new().unwrap();
    let sock_path = base.path().join("dir with spaces").join("rootgate sock");
    let audit_path = base.path().join("audit.jsonl");
    let work_dir = base.path().join("work dir");
    std::fs::create_dir(&work_dir).unwrap();

    let audit_sink = Arc::new(JsonlFileSink::open(&audit_path).unwrap());
    let my_uid = Uid::new(rustix::process::geteuid().as_raw());
    let srv = start_test_server(
        sock_path.clone(),
        my_uid,
        ApprovalPolicy::new_manual(),
        audit_sink,
        true,
        CancelGrace::parse("2s").unwrap(),
    )
    .await;
    let stdin_tx = srv.stdin_tx.as_ref().unwrap();

    // 1. Binary non-UTF-8 stdin -> stdout passthrough via `--socket`
    let payload: Vec<u8> = vec![0x00, 0x01, 0xFE, 0xFF, b'\n', b'o', b'k', 0x00];
    let mut child = Command::new(BIN)
        .arg("run")
        .arg("--socket")
        .arg(&srv.sock_path)
        .arg("--")
        .arg("/bin/cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut child_stdin = child.stdin.take().unwrap();
    let write_payload = payload.clone();
    let writer = std::thread::spawn(move || {
        child_stdin.write_all(&write_payload).unwrap();
        drop(child_stdin);
    });

    wait_for_console_contains(&srv.console, "Request #1").await;
    stdin_tx.send("y\n".to_owned()).await.unwrap();

    let out = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap())
        .await
        .unwrap();
    writer.join().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, payload);
    assert!(out.stderr.is_empty());

    // 2. ROOTGATE_SOCKET env var + --chdir + separate stdout/stderr + exit code 42
    let sock_for_env = srv.sock_path.clone();
    let work_for_cmd = work_dir.clone();
    let run_handle = tokio::task::spawn_blocking(move || {
        Command::new(BIN)
            .env("ROOTGATE_SOCKET", &sock_for_env)
            .arg("run")
            .arg("--chdir")
            .arg(&work_for_cmd)
            .args([
                "--",
                "/bin/sh",
                "-c",
                "pwd; printf 'out-data'; printf 'err-data' >&2; exit 42",
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    });
    wait_for_console_contains(&srv.console, "Request #2").await;
    stdin_tx.send("yes\n".to_owned()).await.unwrap();

    let out = run_handle.await.unwrap();
    assert_eq!(out.status.code(), Some(42));
    let expected_pwd = work_dir.canonicalize().unwrap();
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("{}\nout-data", expected_pwd.display())
    );
    assert_eq!(String::from_utf8(out.stderr).unwrap(), "err-data");

    // 3. Explicit deny (`n`) and fail-closed empty Enter (`\n`) both exit 126 without running command
    let marker = base.path().join("must-not-exist");
    for (req_num, reply) in [(3u64, "n\n"), (4u64, "\n")] {
        let sock_clone = srv.sock_path.clone();
        let marker_clone = marker.clone();
        let run_handle = tokio::task::spawn_blocking(move || {
            Command::new(BIN)
                .arg("run")
                .arg("--socket")
                .arg(&sock_clone)
                .args(["--", "/bin/touch"])
                .arg(&marker_clone)
                .stdin(Stdio::null())
                .output()
                .unwrap()
        });
        wait_for_console_contains(&srv.console, &format!("Request #{req_num}")).await;
        stdin_tx.send(reply.to_owned()).await.unwrap();
        let out = run_handle.await.unwrap();
        assert_eq!(out.status.code(), Some(126));
        assert!(!marker.exists(), "denied command must never execute");
    }

    // Clean shutdown and verify socket unlinked + 0600 JSONL audit contents
    srv.shutdown_tx.send(ShutdownMode::Graceful).unwrap();
    srv.task.await.unwrap().unwrap();
    assert!(!srv.sock_path.exists());

    let mode = std::fs::metadata(&audit_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    let records: Vec<serde_json::Value> = audit_text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();

    assert!(
        records
            .iter()
            .any(|r| r["event"] == "requested" && r["request_id"] == 1)
    );
    assert!(
        records.iter().any(|r| r["event"] == "decision"
            && r["request_id"] == 1
            && r["decision"] == "approved")
    );
    assert!(records.iter().any(|r| {
        r["event"] == "completed"
            && r["request_id"] == 2
            && r["outcome"]["kind"] == "exited"
            && r["outcome"]["value"] == 42
    }));
    assert_eq!(
        records
            .iter()
            .filter(|r| {
                r["event"] == "decision"
                    && r["decision"] == "denied"
                    && r["reason"] == "operator_denied"
            })
            .count(),
        2
    );
}

#[tokio::test]
async fn open_non_eof_stdin_pipe_exits_immediately() {
    let base = TempDir::new().unwrap();
    let sock_path = base.path().join("run").join("sock");
    let my_uid = Uid::new(rustix::process::geteuid().as_raw());
    let policy = ApprovalPolicy::new_auto(
        Instant::now(),
        AutoDuration::parse("1m").unwrap(),
        ExpiryBehavior::RevertToManual,
    )
    .unwrap();
    let srv = start_test_server(
        sock_path,
        my_uid,
        policy,
        Arc::new(MemoryAuditSink::new()),
        false,
        CancelGrace::parse("2s").unwrap(),
    )
    .await;

    let mut child = Command::new(BIN)
        .arg("run")
        .arg("--socket")
        .arg(&srv.sock_path)
        .args(["--", "/bin/true"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Keep stdin pipe write end open while `true` executes and exits
    let _keep_stdin_open = child.stdin.take().unwrap();
    let status = timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || child.wait().unwrap()),
    )
    .await
    .expect("rootgate run -- true must not hang on open non-EOF stdin pipe")
    .unwrap();
    assert_eq!(status.code(), Some(0));

    drop(_keep_stdin_open);
    srv.shutdown_tx.send(ShutdownMode::Graceful).unwrap();
    srv.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn closed_stdin_or_stderr_maps_safely_to_dev_null_without_fd_hijack_or_panic() {
    let base = TempDir::new().unwrap();
    let sock_path = base.path().join("run").join("sock");
    let my_uid = Uid::new(rustix::process::geteuid().as_raw());
    let policy = ApprovalPolicy::new_auto(
        Instant::now(),
        AutoDuration::parse("1m").unwrap(),
        ExpiryBehavior::RevertToManual,
    )
    .unwrap();
    let srv = start_test_server(
        sock_path.clone(),
        my_uid,
        policy,
        Arc::new(MemoryAuditSink::new()),
        false,
        CancelGrace::parse("2s").unwrap(),
    )
    .await;

    // 1. Closed stdin (`<&-`) against live broker: Rust std runtime maps FD 0 to /dev/null
    // before main(), preventing Tokio epoll/waker FD hijack; remote `cat` reads EOF (0 bytes) and exits 0.
    let sock_clone = sock_path.clone();
    let out = tokio::task::spawn_blocking(move || {
        Command::new("/bin/sh")
            .args(["-c", r#""$1" run --socket "$2" -- /bin/cat <&-"#, "_"])
            .arg(BIN)
            .arg(&sock_clone)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    assert!(out.stderr.is_empty());

    // 2. Closed stderr (`2>&-`) against live broker exits 0 cleanly without panic
    let sock_clone = sock_path.clone();
    let out = tokio::task::spawn_blocking(move || {
        Command::new("/bin/sh")
            .args([
                "-c",
                r#""$1" run --socket "$2" -- /bin/sh -c 'echo err >&2' 2>&-"#,
                "_",
            ])
            .arg(BIN)
            .arg(&sock_clone)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // 3. Closed stderr (`2>&-`) on broker connection error exits 125 cleanly (NOT panic exit 101)
    let missing_sock = base.path().join("does-not-exist.sock");
    let out = tokio::task::spawn_blocking(move || {
        Command::new("/bin/sh")
            .args(["-c", r#""$1" run --socket "$2" -- /bin/true 2>&-"#, "_"])
            .arg(BIN)
            .arg(&missing_sock)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(out.status.code(), Some(125));

    srv.shutdown_tx.send(ShutdownMode::Graceful).unwrap();
    srv.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn stdin_flood_plus_client_sigint_cancels_without_deadlock_and_kills_grandchild() {
    let base = TempDir::new().unwrap();
    let sock_path = base.path().join("run").join("sock");
    let my_uid = Uid::new(rustix::process::geteuid().as_raw());
    let policy = ApprovalPolicy::new_auto(
        Instant::now(),
        AutoDuration::parse("1m").unwrap(),
        ExpiryBehavior::RevertToManual,
    )
    .unwrap();
    let srv = start_test_server(
        sock_path,
        my_uid,
        policy,
        Arc::new(MemoryAuditSink::new()),
        false,
        CancelGrace::parse("1s").unwrap(),
    )
    .await;

    // 1. Stdin flood + SIGINT to compiled `rootgate run`
    let mut child = Command::new(BIN)
        .arg("run")
        .arg("--socket")
        .arg(&srv.sock_path)
        .args([
            "--",
            "/bin/sh",
            "-c",
            "(trap '' TERM; sleep 30) & echo $!; wait",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let client_pid = RustixPid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    let mut client_stdin = child.stdin.take().unwrap();
    let client_stdout = child.stdout.take().unwrap();

    // Flood stdin continuously without reading it on the remote side
    let flood_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flood_stop_clone = Arc::clone(&flood_stop);
    let flood_thread = std::thread::spawn(move || {
        let zeros = [0u8; 4096];
        while !flood_stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
            if client_stdin.write_all(&zeros).is_err() {
                break;
            }
        }
    });

    // Wait for remote command to emit grandchild PID
    let (gc_pid, mut out_reader) = tokio::task::spawn_blocking(move || {
        let mut reader = io::BufReader::new(client_stdout);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let pid = line.trim().parse::<i32>().unwrap();
        (pid, reader)
    })
    .await
    .unwrap();
    sleep(Duration::from_millis(50)).await;

    // Send SIGINT to `rootgate run`: control socket must remain unblocked by stdin flood
    rustix::process::kill_process(client_pid, Signal::INT).unwrap();

    let status = timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || child.wait().unwrap()),
    )
    .await
    .expect("rootgate run must cancel promptly on SIGINT despite stdin flood")
    .unwrap();
    assert!(
        matches!(status.code(), Some(130 | 137 | 143)),
        "expected signal exit code after cancel, got {:?}",
        status.code()
    );

    // Pipe EOF proves both child and SIGTERM-ignoring grandchild closed stdout (dead)
    timeout(
        Duration::from_secs(2),
        tokio::task::spawn_blocking(move || {
            let mut rest = Vec::new();
            out_reader.read_to_end(&mut rest).unwrap();
        }),
    )
    .await
    .expect("stdout pipe must reach EOF once grandchild is killed")
    .unwrap();

    let gc_rustix_pid = RustixPid::from_raw(gc_pid).unwrap();
    let mut gc_dead = false;
    for _ in 0..40 {
        if matches!(
            rustix::process::test_kill_process(gc_rustix_pid),
            Err(rustix::io::Errno::SRCH)
        ) {
            gc_dead = true;
            break;
        }
        if let Ok(proc_status) = std::fs::read_to_string(format!("/proc/{gc_pid}/status"))
            && proc_status.lines().any(|l| l.starts_with("State:\tZ"))
        {
            gc_dead = true;
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    assert!(gc_dead, "grandchild pid {gc_pid} must be dead after cancel");

    flood_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = flood_thread.join();

    srv.shutdown_tx.send(ShutdownMode::Graceful).unwrap();
    srv.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn pipeline_sigpipe_terminates_remote_seq_cleanly() {
    let base = TempDir::new().unwrap();
    let sock_path = base.path().join("run").join("sock");
    let my_uid = Uid::new(rustix::process::geteuid().as_raw());
    let audit = Arc::new(MemoryAuditSink::new());
    let policy = ApprovalPolicy::new_auto(
        Instant::now(),
        AutoDuration::parse("1m").unwrap(),
        ExpiryBehavior::RevertToManual,
    )
    .unwrap();
    let srv = start_test_server(
        sock_path,
        my_uid,
        policy,
        audit.clone(),
        false,
        CancelGrace::parse("2s").unwrap(),
    )
    .await;

    let sock_clone = srv.sock_path.clone();
    let out = timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || {
            Command::new("/bin/sh")
                .args([
                    "-c",
                    r#""$1" run --socket "$2" -- seq 1000000 | head -n 1"#,
                    "_",
                ])
                .arg(BIN)
                .arg(&sock_clone)
                .stdin(Stdio::null())
                .output()
                .unwrap()
        }),
    )
    .await
    .expect("pipeline must terminate promptly on SIGPIPE")
    .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "1\n");

    // Wait briefly for the server session to finish recording the completed audit event
    let mut completed_outcome = None;
    for _ in 0..200 {
        if let Some(rec) = audit
            .records()
            .into_iter()
            .find(|r| r.event == AuditEventKind::Completed)
        {
            completed_outcome = rec.outcome;
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    let outcome = completed_outcome.expect("expected completed audit record for seq");
    assert_eq!(outcome.kind, "signaled");
    assert_eq!(outcome.value, 13, "expected SIGPIPE (13) -> exit code 141");

    srv.shutdown_tx.send(ShutdownMode::Graceful).unwrap();
    srv.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn timed_auto_revert_and_auto_only_expiry_drain() {
    let my_uid = Uid::new(rustix::process::geteuid().as_raw());

    // Part A: interactive `a 1s` approves #1, auto-approves #2, then reverts to manual for #3
    let base_a = TempDir::new().unwrap();
    let sock_a = base_a.path().join("run").join("sock");
    let srv_a = start_test_server(
        sock_a.clone(),
        my_uid,
        ApprovalPolicy::new_manual(),
        Arc::new(MemoryAuditSink::new()),
        true,
        CancelGrace::parse("2s").unwrap(),
    )
    .await;
    let stdin_tx = srv_a.stdin_tx.as_ref().unwrap();

    // #1: operator approves with `a 1s`
    let sock_clone = sock_a.clone();
    let h1 = tokio::task::spawn_blocking(move || {
        Command::new(BIN)
            .arg("run")
            .arg("--socket")
            .arg(&sock_clone)
            .args(["--", "/bin/true"])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    });
    wait_for_console_contains(&srv_a.console, "Request #1").await;
    stdin_tx.send("a 1s\n".to_owned()).await.unwrap();
    assert_eq!(h1.await.unwrap().status.code(), Some(0));

    // #2: auto-approved immediately without prompt
    let sock_clone = sock_a.clone();
    let out2 = tokio::task::spawn_blocking(move || {
        Command::new(BIN)
            .arg("run")
            .arg("--socket")
            .arg(&sock_clone)
            .args(["--", "/bin/true"])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(out2.status.code(), Some(0));
    assert!(!srv_a.console.contents().contains("Request #2"));

    // Wait for 1s lease to expire and revert to manual
    wait_for_console_contains(&srv_a.console, "reverted to manual mode").await;

    // #3: prompts manually again
    let sock_clone = sock_a.clone();
    let h3 = tokio::task::spawn_blocking(move || {
        Command::new(BIN)
            .arg("run")
            .arg("--socket")
            .arg(&sock_clone)
            .args(["--", "/bin/true"])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    });
    wait_for_console_contains(&srv_a.console, "Request #3").await;
    stdin_tx.send("y\n".to_owned()).await.unwrap();
    assert_eq!(h3.await.unwrap().status.code(), Some(0));

    srv_a.shutdown_tx.send(ShutdownMode::Graceful).unwrap();
    srv_a.task.await.unwrap().unwrap();

    // Part B: --auto-only expiry closes listener, rejects new requests, drains in-flight command, unlinks socket
    let base_b = TempDir::new().unwrap();
    let sock_b = base_b.path().join("run").join("sock");
    let lease_start = Instant::now() - Duration::from_millis(300);
    let policy_b = ApprovalPolicy::new_auto(
        lease_start,
        AutoDuration::parse("1s").unwrap(),
        ExpiryBehavior::StopAccepting,
    )
    .unwrap();
    let srv_b = start_test_server(
        sock_b.clone(),
        my_uid,
        policy_b,
        Arc::new(MemoryAuditSink::new()),
        false,
        CancelGrace::parse("2s").unwrap(),
    )
    .await;

    // Start an in-flight command lasting ~1.2s so it reliably starts within ~700ms headroom and spans expiry
    let mut inflight = Command::new(BIN)
        .arg("run")
        .arg("--socket")
        .arg(&sock_b)
        .args(["--", "/bin/sh", "-c", "echo started; sleep 1.2; echo done"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let inflight_stdout = inflight.stdout.take().unwrap();
    let mut out_reader = tokio::task::spawn_blocking(move || {
        let mut reader = io::BufReader::new(inflight_stdout);
        let mut first = String::new();
        reader.read_line(&mut first).unwrap();
        assert_eq!(first, "started\n");
        reader
    })
    .await
    .unwrap();

    // Wait for auto-only expiry while command #1 is still running
    wait_for_console_contains(&srv_b.console, "auto-only window expired").await;
    // Brief pause so server accept loop has dropped listener
    sleep(Duration::from_millis(25)).await;

    // New request after expiry must fail (125 connection refused or 126 auto_window_expired)
    let sock_clone = sock_b.clone();
    let late_out = tokio::task::spawn_blocking(move || {
        Command::new(BIN)
            .arg("run")
            .arg("--socket")
            .arg(&sock_clone)
            .args(["--", "/bin/true"])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        matches!(late_out.status.code(), Some(125 | 126)),
        "post-expiry request must be rejected, got {:?}",
        late_out.status.code()
    );

    // In-flight command finishes cleanly with exit 0 and complete stdout
    let inflight_status = tokio::task::spawn_blocking(move || {
        let mut rest = String::new();
        out_reader.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "done\n");
        inflight.wait().unwrap()
    })
    .await
    .unwrap();
    assert_eq!(inflight_status.code(), Some(0));

    // Server exits cleanly on its own and unlinks socket
    timeout(Duration::from_secs(3), srv_b.task)
        .await
        .expect("auto-only server must exit cleanly after draining in-flight commands")
        .unwrap()
        .unwrap();
    assert!(!sock_b.exists(), "socket must be unlinked on clean exit");
}

#[tokio::test]
async fn real_kernel_so_peercred_uid_mismatch_rejected_and_audited() {
    let base = TempDir::new().unwrap();
    let sock_path = base.path().join("run").join("sock");
    let my_uid = Uid::new(rustix::process::geteuid().as_raw());
    let wrong_uid = Uid::new(my_uid.as_raw().wrapping_add(1));
    let audit = Arc::new(MemoryAuditSink::new());

    let policy = ApprovalPolicy::new_auto(
        Instant::now(),
        AutoDuration::parse("1m").unwrap(),
        ExpiryBehavior::RevertToManual,
    )
    .unwrap();
    let srv = start_test_server(
        sock_path.clone(),
        wrong_uid,
        policy,
        audit.clone(),
        false,
        CancelGrace::parse("2s").unwrap(),
    )
    .await;

    let out = tokio::task::spawn_blocking(move || {
        Command::new(BIN)
            .arg("run")
            .arg("--socket")
            .arg(&sock_path)
            .args(["--", "/bin/true"])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(out.status.code(), Some(125));

    // Wait briefly for auth_rejected audit event to be recorded
    let mut rejected = None;
    for _ in 0..200 {
        if let Some(rec) = audit
            .records()
            .into_iter()
            .find(|r| r.event == AuditEventKind::AuthRejected)
        {
            rejected = Some(rec);
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    let rec = rejected.expect("expected auth_rejected audit event");
    let peer = rec
        .peer
        .expect("expected peer credentials in auth_rejected");
    assert_eq!(peer.uid(), my_uid);
    assert!(peer.pid().as_raw() > 0);

    srv.shutdown_tx.send(ShutdownMode::Graceful).unwrap();
    srv.task.await.unwrap().unwrap();
}
