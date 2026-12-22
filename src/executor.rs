//! Isolated process-group command executor with clean fixed root environment
//! and `SIGTERM` -> `SIGKILL` cancellation covering grandchild processes.

use std::future::Future;
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::ExitStatus;
use std::time::Duration;

use rustix::process::{Pid as RustixPid, Signal};
use thiserror::Error;
use tokio::sync::watch;
use tokio::time::{Instant, sleep, sleep_until};

use crate::types::{CancelGrace, ExitOutcome, ValidatedCommand, ValidatedCwd, ValidatedStdio};

/// Strictly clean fixed environment passed to every executed root command.
pub const CLEAN_ROOT_ENV: [(&str, &str); 5] = [
    (
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    ),
    ("HOME", "/root"),
    ("USER", "root"),
    ("LOGNAME", "root"),
    ("TERM", "xterm-256color"),
];

const PGID_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Cancellation directive delivered to a running command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelMode {
    /// Normal execution (no cancellation requested).
    None,
    /// Send `SIGTERM` to the process group, wait up to `cancel_grace`, then `SIGKILL`.
    Graceful,
    /// Escalate immediately to `SIGKILL` on the process group (e.g. second server `SIGINT`).
    ImmediateKill,
}

/// Errors validating `cwd`, spawning, or waiting on an executed command.
#[derive(Debug, Error)]
pub enum ExecError {
    #[error("invalid working directory {path:?}: {source}")]
    InvalidCwd { path: PathBuf, source: io::Error },
    #[error("working directory {path:?} is not a directory")]
    CwdNotDirectory { path: PathBuf },
    #[error("failed to spawn {program:?}: {source}")]
    SpawnFailed { program: String, source: io::Error },
    #[error("spawned child process did not report a valid PID")]
    MissingChildPid,
    #[error("failed while waiting for child process: {source}")]
    WaitFailed { source: io::Error },
}

/// Narrow async boundary for executing validated commands with attached stdio FDs.
pub trait CommandExecutor: Send + Sync {
    fn execute<'a>(
        &'a self,
        cwd: ValidatedCwd,
        cmd: ValidatedCommand,
        stdio: ValidatedStdio,
        cancel_rx: watch::Receiver<CancelMode>,
        cancel_grace: CancelGrace,
    ) -> Pin<Box<dyn Future<Output = Result<ExitOutcome, ExecError>> + Send + 'a>>;
}

/// Real OS process-group executor using `tokio::process::Command` and `rustix::process`.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsCommandExecutor;

impl CommandExecutor for OsCommandExecutor {
    fn execute<'a>(
        &'a self,
        cwd: ValidatedCwd,
        cmd: ValidatedCommand,
        stdio: ValidatedStdio,
        cancel_rx: watch::Receiver<CancelMode>,
        cancel_grace: CancelGrace,
    ) -> Pin<Box<dyn Future<Output = Result<ExitOutcome, ExecError>> + Send + 'a>> {
        Box::pin(execute_os_command(cwd, cmd, stdio, cancel_rx, cancel_grace))
    }
}

async fn execute_os_command(
    cwd: ValidatedCwd,
    cmd: ValidatedCommand,
    stdio: ValidatedStdio,
    mut cancel_rx: watch::Receiver<CancelMode>,
    cancel_grace: CancelGrace,
) -> Result<ExitOutcome, ExecError> {
    let meta = std::fs::metadata(cwd.as_path()).map_err(|source| ExecError::InvalidCwd {
        path: cwd.as_path().to_path_buf(),
        source,
    })?;
    if !meta.is_dir() {
        return Err(ExecError::CwdNotDirectory {
            path: cwd.as_path().to_path_buf(),
        });
    }

    // Spawn in an inner scope so `Command` (and parent copies of the 3 stdio
    // OwnedFds) are dropped and closed immediately after spawn returns.
    let mut child = {
        let (stdin, stdout, stderr) = stdio.into_stdio();
        let mut command = tokio::process::Command::new(cmd.program());
        command
            .args(cmd.args())
            .current_dir(cwd.as_path())
            .env_clear()
            .envs(CLEAN_ROOT_ENV)
            .stdin(stdin)
            .stdout(stdout)
            .stderr(stderr)
            .process_group(0)
            .kill_on_drop(true);
        command.spawn().map_err(|source| ExecError::SpawnFailed {
            program: cmd.program().to_owned(),
            source,
        })?
    };

    let pgid = child
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .and_then(RustixPid::from_raw)
        .ok_or(ExecError::MissingChildPid)?;

    // Phase 1: Wait for normal completion or a cancellation directive.
    let cancel_mode = loop {
        let current = *cancel_rx.borrow_and_update();
        if current != CancelMode::None {
            break current;
        }
        tokio::select! {
            res = child.wait() => {
                let status = res.map_err(|source| ExecError::WaitFailed { source })?;
                return Ok(exit_status_to_outcome(status));
            }
            changed = cancel_rx.changed() => {
                if changed.is_err() {
                    let status = child
                        .wait()
                        .await
                        .map_err(|source| ExecError::WaitFailed { source })?;
                    return Ok(exit_status_to_outcome(status));
                }
            }
        }
    };

    let mut leader_status: Option<ExitStatus> = None;

    // Phase 2: Graceful SIGTERM + grace window waiting for both leader exit and
    // full process-group disappearance (covering SIGTERM-ignoring grandchildren).
    if cancel_mode == CancelMode::Graceful {
        let _ = rustix::process::kill_process_group(pgid, Signal::TERM);
        let deadline = Instant::now() + cancel_grace.as_duration();
        let mut watch_open = true;

        loop {
            if let Some(status) = leader_status {
                if pgid_is_gone(pgid) {
                    return Ok(exit_status_to_outcome(status));
                }
                tokio::select! {
                    () = sleep(PGID_POLL_INTERVAL) => {}
                    () = sleep_until(deadline) => break,
                    changed = cancel_rx.changed(), if watch_open => {
                        match changed {
                            Ok(()) => {
                                if *cancel_rx.borrow_and_update() == CancelMode::ImmediateKill {
                                    break;
                                }
                            }
                            Err(_) => watch_open = false,
                        }
                    }
                }
            } else {
                tokio::select! {
                    res = child.wait() => {
                        let status = res.map_err(|source| ExecError::WaitFailed { source })?;
                        leader_status = Some(status);
                        if pgid_is_gone(pgid) {
                            return Ok(exit_status_to_outcome(status));
                        }
                    }
                    () = sleep_until(deadline) => break,
                    changed = cancel_rx.changed(), if watch_open => {
                        match changed {
                            Ok(()) => {
                                if *cancel_rx.borrow_and_update() == CancelMode::ImmediateKill {
                                    break;
                                }
                            }
                            Err(_) => watch_open = false,
                        }
                    }
                }
            }
        }
    }

    // Phase 3: Escalate to SIGKILL only if the leader or any PGID member still exists.
    if leader_status.is_none() || !pgid_is_gone(pgid) {
        let _ = rustix::process::kill_process_group(pgid, Signal::KILL);
    }

    let final_status = match leader_status {
        Some(status) => status,
        None => child
            .wait()
            .await
            .map_err(|source| ExecError::WaitFailed { source })?,
    };
    Ok(exit_status_to_outcome(final_status))
}

fn pgid_is_gone(pgid: RustixPid) -> bool {
    matches!(
        rustix::process::test_kill_process_group(pgid),
        Err(rustix::io::Errno::SRCH)
    )
}

fn exit_status_to_outcome(status: ExitStatus) -> ExitOutcome {
    if let Some(code) = status.code() {
        ExitOutcome::Exited(code)
    } else if let Some(sig) = status.signal() {
        ExitOutcome::Signaled(sig)
    } else {
        ExitOutcome::Exited(125)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::os::fd::OwnedFd;

    use rustix::fs::{Mode, OFlags};
    use tempfile::{NamedTempFile, TempDir};

    use crate::audit::JsonlFileSink;

    fn pipe_stdio() -> (
        ValidatedStdio,
        std::io::PipeWriter,
        std::io::PipeReader,
        std::io::PipeReader,
    ) {
        let (in_r, in_w) = std::io::pipe().unwrap();
        let (out_r, out_w) = std::io::pipe().unwrap();
        let (err_r, err_w) = std::io::pipe().unwrap();
        let stdio = ValidatedStdio::try_new(in_r.into(), out_w.into(), err_w.into()).unwrap();
        (stdio, in_w, out_r, err_r)
    }

    fn dev_null_stdio() -> ValidatedStdio {
        let open = |flags: OFlags| -> OwnedFd {
            rustix::fs::open("/dev/null", flags | OFlags::CLOEXEC, Mode::empty()).unwrap()
        };
        ValidatedStdio::try_new(
            open(OFlags::RDONLY),
            open(OFlags::WRONLY),
            open(OFlags::WRONLY),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn clean_root_env_isolation_and_cwd_applied() {
        let dir = TempDir::new().unwrap();
        let cwd = ValidatedCwd::try_from_path(dir.path().to_path_buf()).unwrap();
        let cmd = ValidatedCommand::try_from_argv(vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "pwd; env".to_owned(),
        ])
        .unwrap();
        let (stdio, in_w, mut out_r, mut err_r) = pipe_stdio();
        drop(in_w);

        let (_tx, rx) = watch::channel(CancelMode::None);
        let outcome = OsCommandExecutor
            .execute(cwd, cmd, stdio, rx, CancelGrace::parse("2s").unwrap())
            .await
            .unwrap();
        assert_eq!(outcome, ExitOutcome::Exited(0));

        let mut stdout = String::new();
        out_r.read_to_string(&mut stdout).unwrap();
        let mut stderr = String::new();
        err_r.read_to_string(&mut stderr).unwrap();
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");

        let mut lines = stdout.lines();
        assert_eq!(
            lines.next().unwrap(),
            dir.path().canonicalize().unwrap().to_str().unwrap()
        );

        let mut env_map = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once('=') {
                env_map.insert(k.to_owned(), v.to_owned());
            }
        }

        // Verify all 5 CLEAN_ROOT_ENV variables match and no ambient parent env vars leaked
        // (note: /bin/sh itself may set PWD or SHLVL).
        for (k, v) in CLEAN_ROOT_ENV {
            assert_eq!(
                env_map.get(k).map(String::as_str),
                Some(v),
                "expected clean env {k}={v}"
            );
        }
        for key in env_map.keys() {
            let is_clean = CLEAN_ROOT_ENV.iter().any(|(k, _)| k == key);
            let is_shell_builtin = matches!(key.as_str(), "PWD" | "SHLVL" | "_");
            assert!(
                is_clean || is_shell_builtin,
                "unexpected ambient env var leaked into child: {key}"
            );
        }
    }

    #[tokio::test]
    async fn invalid_or_non_directory_cwd_fails_cleanly() {
        let tmp_file = NamedTempFile::new().unwrap();
        let file_cwd = ValidatedCwd::try_from_path(tmp_file.path().to_path_buf()).unwrap();
        let cmd = ValidatedCommand::try_from_argv(vec!["/bin/true".to_owned()]).unwrap();
        let (_tx, rx) = watch::channel(CancelMode::None);

        let err = OsCommandExecutor
            .execute(
                file_cwd,
                cmd.clone(),
                dev_null_stdio(),
                rx.clone(),
                CancelGrace::parse("2s").unwrap(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::CwdNotDirectory { .. }));

        let missing_cwd =
            ValidatedCwd::try_from_str("/nonexistent-rootgate-test-dir-99999").unwrap();
        let err = OsCommandExecutor
            .execute(
                missing_cwd,
                cmd,
                dev_null_stdio(),
                rx,
                CancelGrace::parse("2s").unwrap(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::InvalidCwd { .. }));
    }

    #[tokio::test]
    async fn proc_self_fd_has_zero_leaked_cloexec_server_or_audit_fds() {
        use std::os::fd::AsRawFd;

        let dir = TempDir::new().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let _audit_sink = JsonlFileSink::open(&audit_path).unwrap();
        let cloexec_fd =
            rustix::fs::open(&audit_path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let cloexec_raw = cloexec_fd.as_raw_fd();

        let cwd = ValidatedCwd::try_from_str("/tmp").unwrap();
        // List /proc/self/fd with symlink targets so we verify neither our
        // audit log FD nor our O_CLOEXEC FD leaked into the child (ignoring any
        // unrelated non-CLOEXEC FDs inherited by the outer test harness).
        let cmd = ValidatedCommand::try_from_argv(vec![
            "/bin/ls".to_owned(),
            "-la".to_owned(),
            "/proc/self/fd".to_owned(),
        ])
        .unwrap();
        let (stdio, in_w, mut out_r, mut err_r) = pipe_stdio();
        drop(in_w);

        let (_tx, rx) = watch::channel(CancelMode::None);
        let outcome = OsCommandExecutor
            .execute(cwd, cmd, stdio, rx, CancelGrace::parse("2s").unwrap())
            .await
            .unwrap();
        assert_eq!(outcome, ExitOutcome::Exited(0));

        let mut stdout = String::new();
        out_r.read_to_string(&mut stdout).unwrap();
        let mut stderr = String::new();
        err_r.read_to_string(&mut stderr).unwrap();
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");

        assert!(
            !stdout.contains("audit.jsonl"),
            "audit log FD leaked into child /proc/self/fd:\n{stdout}"
        );
        let cloexec_marker = format!(" {cloexec_raw} ->");
        assert!(
            !stdout.contains(&cloexec_marker),
            "O_CLOEXEC fd {cloexec_raw} leaked into child /proc/self/fd:\n{stdout}"
        );
    }

    #[tokio::test]
    async fn binary_stdin_to_stdout_and_separate_stderr_pipes() {
        let cwd = ValidatedCwd::try_from_str("/tmp").unwrap();
        let cmd = ValidatedCommand::try_from_argv(vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "printf 'err-msg' >&2; cat".to_owned(),
        ])
        .unwrap();
        let (stdio, mut in_w, mut out_r, mut err_r) = pipe_stdio();

        let payload: Vec<u8> = vec![0x00, 0x01, 0xFE, 0xFF, b'o', b'k', 0x00];
        let write_payload = payload.clone();
        let writer = std::thread::spawn(move || {
            in_w.write_all(&write_payload).unwrap();
            drop(in_w);
        });

        let (_tx, rx) = watch::channel(CancelMode::None);
        let outcome = OsCommandExecutor
            .execute(cwd, cmd, stdio, rx, CancelGrace::parse("2s").unwrap())
            .await
            .unwrap();
        writer.join().unwrap();
        assert_eq!(outcome, ExitOutcome::Exited(0));

        let mut got_out = Vec::new();
        out_r.read_to_end(&mut got_out).unwrap();
        assert_eq!(got_out, payload);

        let mut got_err = String::new();
        err_r.read_to_string(&mut got_err).unwrap();
        assert_eq!(got_err, "err-msg");
    }

    #[tokio::test]
    async fn graceful_cancel_terminates_sigterm_responsive_child() {
        let cwd = ValidatedCwd::try_from_str("/tmp").unwrap();
        let cmd = ValidatedCommand::try_from_argv(vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "echo ready; exec sleep 30".to_owned(),
        ])
        .unwrap();
        let (stdio, in_w, mut out_r, _err_r) = pipe_stdio();
        drop(in_w);

        let (cancel_tx, cancel_rx) = watch::channel(CancelMode::None);
        let exec_task = tokio::spawn(async move {
            OsCommandExecutor
                .execute(
                    cwd,
                    cmd,
                    stdio,
                    cancel_rx,
                    CancelGrace::parse("5s").unwrap(),
                )
                .await
        });

        // Wait until child is running
        let mut ready_buf = [0u8; 6];
        tokio::task::spawn_blocking(move || {
            out_r.read_exact(&mut ready_buf).unwrap();
            assert_eq!(&ready_buf, b"ready\n");
        })
        .await
        .unwrap();

        let started = Instant::now();
        cancel_tx.send(CancelMode::Graceful).unwrap();
        let outcome = exec_task.await.unwrap().unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "SIGTERM-responsive child should exit well before 5s grace"
        );
        assert_eq!(outcome, ExitOutcome::Signaled(15));
    }

    #[tokio::test]
    async fn graceful_cancel_kills_sigterm_ignoring_grandchild_after_grace_and_immediate_kill() {
        // 1. Leader exits on SIGTERM while grandchild ignores SIGTERM; grace expires -> SIGKILL kills grandchild!
        let cwd = ValidatedCwd::try_from_str("/tmp").unwrap();
        let cmd = ValidatedCommand::try_from_argv(vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "(trap '' TERM; sleep 30) & echo $!; wait".to_owned(),
        ])
        .unwrap();
        let (stdio, in_w, out_r, _err_r) = pipe_stdio();
        drop(in_w);

        let (cancel_tx, cancel_rx) = watch::channel(CancelMode::None);
        let exec_task = tokio::spawn(async move {
            OsCommandExecutor
                .execute(
                    cwd,
                    cmd,
                    stdio,
                    cancel_rx,
                    CancelGrace::parse("1s").unwrap(),
                )
                .await
        });

        // Read grandchild PID from stdout (keep out_r open to verify EOF once grandchild dies!)
        let (grandchild_pid, mut out_reader) = tokio::task::spawn_blocking(move || {
            let mut reader = io::BufReader::new(out_r);
            let mut line = String::new();
            io::BufRead::read_line(&mut reader, &mut line).unwrap();
            let pid = line.trim().parse::<i32>().unwrap();
            (pid, reader)
        })
        .await
        .unwrap();
        let gc_rustix_pid = RustixPid::from_raw(grandchild_pid).unwrap();
        // Wait briefly for grandchild to install its TERM trap and exec sleep
        sleep(Duration::from_millis(50)).await;

        cancel_tx.send(CancelMode::Graceful).unwrap();
        let _outcome = exec_task.await.unwrap().unwrap();

        // Grandchild held stdout pipe open; EOF proves both parent and grandchild closed it (dead).
        let tail = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::task::spawn_blocking(move || {
                let mut rest = Vec::new();
                out_reader.read_to_end(&mut rest).unwrap();
                rest
            }),
        )
        .await
        .expect("stdout pipe should reach EOF once grandchild is killed by SIGKILL")
        .unwrap();
        assert!(tail.is_empty());

        // Grandchild must be gone (ESRCH) or dead zombie (State: Z in containers where PID 1 does not reap immediately).
        let mut dead = false;
        for _ in 0..40 {
            if matches!(
                rustix::process::test_kill_process(gc_rustix_pid),
                Err(rustix::io::Errno::SRCH)
            ) {
                dead = true;
                break;
            }
            if let Ok(status) = std::fs::read_to_string(format!("/proc/{grandchild_pid}/status"))
                && status.lines().any(|l| l.starts_with("State:\tZ"))
            {
                dead = true;
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
        assert!(
            dead,
            "SIGTERM-ignoring grandchild pid {grandchild_pid} survived SIGKILL escalation"
        );

        // 2. ImmediateKill skips a long 30s cancel_grace immediately
        let cwd = ValidatedCwd::try_from_str("/tmp").unwrap();
        let cmd = ValidatedCommand::try_from_argv(vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "trap '' TERM; echo ready; sleep 30".to_owned(),
        ])
        .unwrap();
        let (stdio, in_w, mut out_r, _err_r) = pipe_stdio();
        drop(in_w);

        let (cancel_tx, cancel_rx) = watch::channel(CancelMode::None);
        let exec_task = tokio::spawn(async move {
            OsCommandExecutor
                .execute(
                    cwd,
                    cmd,
                    stdio,
                    cancel_rx,
                    CancelGrace::parse("30s").unwrap(),
                )
                .await
        });

        tokio::task::spawn_blocking(move || {
            let mut buf = [0u8; 6];
            out_r.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"ready\n");
        })
        .await
        .unwrap();

        let started = Instant::now();
        cancel_tx.send(CancelMode::ImmediateKill).unwrap();
        let outcome = exec_task.await.unwrap().unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "ImmediateKill must skip the 30s cancel grace period"
        );
        assert_eq!(outcome, ExitOutcome::Signaled(9));
    }
}
