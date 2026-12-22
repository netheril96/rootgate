use std::io::{IsTerminal, Write};
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::time::Instant;

use rootgate::audit::{AuditSink, JsonlFileSink, NullAuditSink};
use rootgate::cli::{Cli, Command, RunArgs, ServeArgs, resolve_allowed_peer};
use rootgate::client::{self, EXIT_BROKER_ERROR};
use rootgate::executor::OsCommandExecutor;
use rootgate::operator::{NoopFlusher, RealTtyFlusher, TtyInputFlusher, spawn_stdin_reader_thread};
use rootgate::policy::{ApprovalPolicy, ExpiryBehavior};
use rootgate::server::{
    DEFAULT_REQUEST_READ_TIMEOUT, MAX_CONCURRENT_SESSIONS, ServerConfig, ServerRuntimeDeps,
    ShutdownMode, run_server,
};
use rootgate::socket::{
    SoPeerCredVerifier, SocketOwnershipPolicy, resolve_primary_gid_from_passwd,
};
use rootgate::types::{ValidatedCommand, ValidatedCwd};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Run(args) => handle_run(args),
        Command::Serve(args) => handle_serve(args),
    }
}

fn handle_run(args: RunArgs) -> ExitCode {
    // CRITICAL: Validate stdio FDs 0/1/2 synchronously BEFORE constructing the
    // Tokio runtime or opening any files/sockets, so epoll/waker FDs cannot
    // take over closed stdio slots. Use non-panicking `writeln!` because FD 2
    // itself may be closed (`2>&-`).
    if let Err(err) = client::validate_stdio_fds_open() {
        let _ = writeln!(std::io::stderr(), "rootgate: {err}");
        return ExitCode::from(EXIT_BROKER_ERROR);
    }

    let raw_cwd = match args.chdir {
        Some(dir) => dir,
        None => match std::env::current_dir() {
            Ok(dir) => dir,
            Err(err) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "rootgate: failed to determine current working directory: {err}"
                );
                return ExitCode::from(EXIT_BROKER_ERROR);
            }
        },
    };
    let cwd = match ValidatedCwd::try_from_path(raw_cwd) {
        Ok(cwd) => cwd,
        Err(err) => {
            let _ = writeln!(
                std::io::stderr(),
                "rootgate: invalid working directory: {err}"
            );
            return ExitCode::from(EXIT_BROKER_ERROR);
        }
    };

    let cmd = match ValidatedCommand::try_from_os_args(args.command) {
        Ok(cmd) => cmd,
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "rootgate: invalid command: {err}");
            return ExitCode::from(EXIT_BROKER_ERROR);
        }
    };

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            let _ = writeln!(
                std::io::stderr(),
                "rootgate: failed to initialize async runtime: {err}"
            );
            return ExitCode::from(EXIT_BROKER_ERROR);
        }
    };

    let exit_code = rt.block_on(client::run_client(&args.socket, cwd, cmd));
    ExitCode::from(exit_code)
}

fn handle_serve(args: ServeArgs) -> ExitCode {
    if !rustix::process::geteuid().is_root() {
        eprintln!("rootgate serve: must be run as root (euid == 0)");
        return ExitCode::FAILURE;
    }

    let interactive = args.auto_only.is_none();
    if interactive && !std::io::stdin().is_terminal() {
        eprintln!(
            "rootgate serve: interactive mode requires a TTY on stdin (or use --auto-only <duration>)"
        );
        return ExitCode::FAILURE;
    }

    let sudo_uid = std::env::var("SUDO_UID").ok();
    let sudo_gid = std::env::var("SUDO_GID").ok();
    let allowed_peer = match resolve_allowed_peer(
        args.allow_uid,
        args.allow_gid,
        sudo_uid.as_deref(),
        sudo_gid.as_deref(),
        resolve_primary_gid_from_passwd,
    ) {
        Ok(peer) => peer,
        Err(err) => {
            eprintln!("rootgate serve: {err}");
            return ExitCode::FAILURE;
        }
    };

    let audit_sink: Arc<dyn AuditSink> = match args.audit_log {
        Some(ref path) => match JsonlFileSink::open(path) {
            Ok(sink) => Arc::new(sink),
            Err(err) => {
                eprintln!("rootgate serve: {err}");
                return ExitCode::FAILURE;
            }
        },
        None => Arc::new(NullAuditSink),
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("rootgate serve: failed to initialize async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let result = rt.block_on(async move {
        let now = Instant::now();
        let initial_policy = if let Some(dur) = args.auto_only {
            ApprovalPolicy::new_auto(now, dur, ExpiryBehavior::StopAccepting)
        } else if let Some(dur) = args.auto {
            ApprovalPolicy::new_auto(now, dur, ExpiryBehavior::RevertToManual)
        } else {
            Ok(ApprovalPolicy::new_manual())
        };
        let initial_policy = match initial_policy {
            Ok(policy) => policy,
            Err(err) => {
                eprintln!("rootgate serve: {err}");
                return false;
            }
        };

        let stdin_rx = if interactive {
            match spawn_stdin_reader_thread() {
                Ok(rx) => Some(rx),
                Err(err) => {
                    eprintln!("rootgate serve: failed to start operator stdin reader: {err}");
                    return false;
                }
            }
        } else {
            None
        };

        let mut sigint = match signal(SignalKind::interrupt()) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("rootgate serve: failed to install SIGINT handler: {err}");
                return false;
            }
        };
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("rootgate serve: failed to install SIGTERM handler: {err}");
                return false;
            }
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownMode::None);
        let signal_task = tokio::spawn(async move {
            let mut sigint_count: u8 = 0;
            loop {
                tokio::select! {
                    _ = sigint.recv() => {
                        sigint_count = sigint_count.saturating_add(1);
                        if sigint_count == 1 {
                            let _ = shutdown_tx.send(ShutdownMode::Graceful);
                        } else {
                            let _ = shutdown_tx.send(ShutdownMode::ImmediateKill);
                            break;
                        }
                    }
                    _ = sigterm.recv() => {
                        let _ = shutdown_tx.send(ShutdownMode::Graceful);
                    }
                }
            }
        });

        let flusher: Box<dyn TtyInputFlusher + Send> = if interactive {
            Box::new(RealTtyFlusher)
        } else {
            Box::new(NoopFlusher)
        };

        let config = ServerConfig {
            socket_path: args.socket,
            ownership: SocketOwnershipPolicy::RootOwned {
                allowed_gid: allowed_peer.gid(),
            },
            allowed_uid: allowed_peer.uid(),
            initial_policy,
            cancel_grace: args.cancel_grace,
            max_concurrent_sessions: MAX_CONCURRENT_SESSIONS,
            request_read_timeout: DEFAULT_REQUEST_READ_TIMEOUT,
        };
        let deps = ServerRuntimeDeps {
            peer_verifier: Arc::new(SoPeerCredVerifier::new(allowed_peer.uid())),
            executor: Arc::new(OsCommandExecutor),
            audit_sink,
            console_out: Box::new(std::io::stderr()),
            tty_flusher: flusher,
            stdin_rx,
            shutdown_rx,
            ready_tx: None,
        };

        let run_res = run_server(config, deps).await;
        signal_task.abort();
        match run_res {
            Ok(()) => true,
            Err(err) => {
                eprintln!("rootgate serve: {err}");
                false
            }
        }
    });

    if result {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
