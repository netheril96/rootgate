//! Unprivileged `rootgate run` client using `SCM_RIGHTS` stdio FD passing.

use std::io::{self, Write};
use std::os::fd::AsFd;
use std::path::Path;
use std::time::Duration;

use thiserror::Error;
use tokio::net::UnixStream;
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::timeout;

use crate::protocol::{
    ClientControlFrame, ExecRequest, ServerFrame, read_server_frame, send_exec_request,
    write_client_control_frame,
};
use crate::types::{StdioStream, ValidatedCommand, ValidatedCwd};

/// Exit code for broker, connection, startup, or protocol errors.
pub const EXIT_BROKER_ERROR: u8 = 125;
/// Exit code when the broker denies the execution request.
pub const EXIT_DENIED: u8 = 126;
/// Exit code when interrupted by `SIGINT` (`128 + 2`).
pub const EXIT_INTERRUPTED: u8 = 130;
/// Exit code when terminated by `SIGTERM` (`128 + 15`).
pub const EXIT_TERMINATED: u8 = 143;

const CANCEL_WRITE_TIMEOUT: Duration = Duration::from_secs(1);

/// Errors validating client preconditions before connecting.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("standard stream {stream} is closed or invalid: {errno}")]
    ClosedStdio {
        stream: StdioStream,
        errno: rustix::io::Errno,
    },
}

/// Synchronously validate that FDs 0, 1, and 2 are open before constructing a
/// Tokio runtime or opening any files/sockets (preventing runtime epoll/waker
/// FDs from claiming closed stdio slots).
pub fn validate_stdio_fds_open() -> Result<(), ClientError> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let stderr = io::stderr();

    for (stream, fd) in [
        (StdioStream::Stdin, stdin.as_fd()),
        (StdioStream::Stdout, stdout.as_fd()),
        (StdioStream::Stderr, stderr.as_fd()),
    ] {
        if let Err(errno) = rustix::fs::fcntl_getfl(fd) {
            return Err(ClientError::ClosedStdio { stream, errno });
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientState {
    AwaitingDecision,
    Running,
}

/// Connect to the broker socket, send `ExecRequest` + `[stdin, stdout, stderr]`
/// via `SCM_RIGHTS`, forward `SIGINT`/`SIGTERM` as `Cancel`, and return the
/// final shell-compatible exit code.
pub async fn run_client(socket_path: &Path, cwd: ValidatedCwd, cmd: ValidatedCommand) -> u8 {
    let stream = match UnixStream::connect(socket_path).await {
        Ok(s) => s,
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "rootgate: failed to connect to {}: {err}",
                socket_path.display()
            );
            return EXIT_BROKER_ERROR;
        }
    };

    let req = ExecRequest { cwd, cmd };
    let send_res = {
        let stdin = io::stdin();
        let stdout = io::stdout();
        let stderr = io::stderr();
        send_exec_request(
            &stream,
            &req,
            [stdin.as_fd(), stdout.as_fd(), stderr.as_fd()],
        )
        .await
    };
    if let Err(err) = send_res {
        let _ = writeln!(io::stderr(), "rootgate: failed to send request: {err}");
        return EXIT_BROKER_ERROR;
    }

    let mut sigint = match signal(SignalKind::interrupt()) {
        Ok(s) => s,
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "rootgate: failed to install SIGINT handler: {err}"
            );
            return EXIT_BROKER_ERROR;
        }
    };
    let mut sigterm = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "rootgate: failed to install SIGTERM handler: {err}"
            );
            return EXIT_BROKER_ERROR;
        }
    };

    let (mut read_half, mut write_half) = stream.into_split();
    let mut state = ClientState::AwaitingDecision;
    let mut sigint_count: u8 = 0;
    let mut cancel_exit_code: Option<u8> = None;

    loop {
        tokio::select! {
            _ = sigint.recv() => {
                sigint_count = sigint_count.saturating_add(1);
                if sigint_count >= 2 {
                    return EXIT_INTERRUPTED;
                }
                if cancel_exit_code.is_none() {
                    cancel_exit_code = Some(EXIT_INTERRUPTED);
                    let _ = timeout(
                        CANCEL_WRITE_TIMEOUT,
                        write_client_control_frame(&mut write_half, &ClientControlFrame::Cancel),
                    )
                    .await;
                }
            }
            _ = sigterm.recv() => {
                if cancel_exit_code.is_none() {
                    cancel_exit_code = Some(EXIT_TERMINATED);
                    let _ = timeout(
                        CANCEL_WRITE_TIMEOUT,
                        write_client_control_frame(&mut write_half, &ClientControlFrame::Cancel),
                    )
                    .await;
                }
            }
            frame_res = read_server_frame(&mut read_half) => {
                match frame_res {
                    Ok(Some(frame)) => match (state, frame) {
                        (ClientState::AwaitingDecision, ServerFrame::Accepted { .. }) => {
                            state = ClientState::Running;
                        }
                        (ClientState::AwaitingDecision, ServerFrame::Denied { reason, .. }) => {
                            let _ = writeln!(io::stderr(), "rootgate: denied ({reason})");
                            return EXIT_DENIED;
                        }
                        (_, ServerFrame::Error { message }) => {
                            let _ = writeln!(io::stderr(), "rootgate: broker error: {message}");
                            return EXIT_BROKER_ERROR;
                        }
                        (ClientState::Running, ServerFrame::Exited(outcome)) => {
                            return outcome.to_process_exit_code();
                        }
                        (ClientState::AwaitingDecision, ServerFrame::Exited(_))
                        | (
                            ClientState::Running,
                            ServerFrame::Accepted { .. } | ServerFrame::Denied { .. },
                        ) => {
                            let _ = writeln!(
                                io::stderr(),
                                "rootgate: protocol error: out-of-order server frame"
                            );
                            return EXIT_BROKER_ERROR;
                        }
                    },
                    Ok(None) => {
                        if state == ClientState::AwaitingDecision
                            && let Some(code) = cancel_exit_code
                        {
                            return code;
                        }
                        let _ = writeln!(
                            io::stderr(),
                            "rootgate: broker closed connection unexpectedly"
                        );
                        return EXIT_BROKER_ERROR;
                    }
                    Err(err) => {
                        let _ = writeln!(io::stderr(), "rootgate: protocol error: {err}");
                        return EXIT_BROKER_ERROR;
                    }
                }
            }
        }
    }
}
