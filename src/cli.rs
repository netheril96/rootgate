//! CLI definitions and pure startup configuration resolvers for `rootgate`.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use thiserror::Error;

use crate::socket::{DEFAULT_SOCKET_PATH, PasswdError};
use crate::types::{AllowedPeer, AutoDuration, CancelGrace, Gid, PeerError, Uid};

/// On-demand Linux privilege broker with interactive or timed approval.
#[derive(Debug, Parser)]
#[command(name = "rootgate", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the root-privileged approval broker listening on a Unix socket.
    Serve(ServeArgs),
    /// Submit a command and stdio FDs to a running `rootgate serve` broker.
    Run(RunArgs),
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Unix domain socket path to listen on.
    #[arg(long, env = "ROOTGATE_SOCKET", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,

    /// Non-root caller UID allowed to connect (falls back to $SUDO_UID).
    #[arg(long)]
    pub allow_uid: Option<u32>,

    /// Group ID granted socket access (falls back to $SUDO_GID only when --allow-uid is omitted, otherwise /etc/passwd).
    #[arg(long)]
    pub allow_gid: Option<u32>,

    /// Start with timed auto-approve, reverting to manual prompts on expiry (1s..=24h).
    #[arg(long, conflicts_with = "auto_only")]
    pub auto: Option<AutoDuration>,

    /// Non-interactive timed auto-approve; closes listener and drains on expiry (1s..=24h).
    #[arg(long, conflicts_with = "auto")]
    pub auto_only: Option<AutoDuration>,

    /// Optional JSONL audit log file path (fail-closed on write errors).
    #[arg(long)]
    pub audit_log: Option<PathBuf>,

    /// Grace period between SIGTERM and SIGKILL when cancelling commands (1s..=60s).
    #[arg(long, default_value = "3s")]
    pub cancel_grace: CancelGrace,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Unix domain socket path of the running `rootgate serve` broker.
    #[arg(long, env = "ROOTGATE_SOCKET", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,

    /// Absolute working directory for the remote command (defaults to current working directory).
    #[arg(short = 'D', long)]
    pub chdir: Option<PathBuf>,

    /// Command and arguments to execute directly (no shell invocation).
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<OsString>,
}

/// Errors resolving CLI startup configuration.
#[derive(Debug, Error)]
pub enum CliConfigError {
    #[error("missing allowed caller UID: pass --allow-uid <UID> or run via sudo ($SUDO_UID)")]
    MissingAllowedUid,
    #[error("invalid $SUDO_UID value {0:?}")]
    InvalidSudoUid(String),
    #[error("invalid $SUDO_GID value {0:?}")]
    InvalidSudoGid(String),
    #[error("{0}")]
    Peer(#[from] PeerError),
    #[error("{0}")]
    Passwd(#[from] PasswdError),
}

/// Pure resolver for the allowed peer `(uid, gid)`.
///
/// `$SUDO_GID` is consulted ONLY when both `--allow-gid` and `--allow-uid` were
/// omitted (preventing an explicit `--allow-uid` from inheriting an unrelated
/// invoking user's `$SUDO_GID`). Otherwise, primary GID is resolved via `lookup_gid`.
pub fn resolve_allowed_peer<F>(
    cli_uid: Option<u32>,
    cli_gid: Option<u32>,
    sudo_uid: Option<&str>,
    sudo_gid: Option<&str>,
    lookup_gid: F,
) -> Result<AllowedPeer, CliConfigError>
where
    F: FnOnce(Uid) -> Result<Gid, PasswdError>,
{
    let (uid, uid_from_cli) = match cli_uid {
        Some(raw) => (Uid::new(raw), true),
        None => match sudo_uid {
            Some(raw_str) if !raw_str.is_empty() => {
                let parsed = raw_str
                    .parse::<u32>()
                    .map_err(|_| CliConfigError::InvalidSudoUid(raw_str.to_owned()))?;
                (Uid::new(parsed), false)
            }
            Some(empty) => return Err(CliConfigError::InvalidSudoUid(empty.to_owned())),
            None => return Err(CliConfigError::MissingAllowedUid),
        },
    };

    if uid.is_root() {
        return Err(CliConfigError::Peer(PeerError::RootAllowedUid));
    }

    let gid = match cli_gid {
        Some(raw) => Gid::new(raw),
        None if !uid_from_cli => match sudo_gid {
            Some(raw_str) if !raw_str.is_empty() => {
                let parsed = raw_str
                    .parse::<u32>()
                    .map_err(|_| CliConfigError::InvalidSudoGid(raw_str.to_owned()))?;
                Gid::new(parsed)
            }
            _ => lookup_gid(uid)?,
        },
        None => lookup_gid(uid)?,
    };

    AllowedPeer::new(uid, gid).map_err(CliConfigError::Peer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_allowed_peer_does_not_inherit_unrelated_sudo_gid_when_allow_uid_set() {
        let peer = resolve_allowed_peer(Some(2000), None, Some("1000"), Some("1000"), |uid| {
            assert_eq!(uid, Uid::new(2000));
            Ok(Gid::new(2005))
        })
        .unwrap();
        assert_eq!(peer.uid(), Uid::new(2000));
        assert_eq!(peer.gid(), Gid::new(2005));
    }

    #[test]
    fn resolve_allowed_peer_uses_sudo_uid_and_sudo_gid_when_flags_omitted() {
        let peer = resolve_allowed_peer(None, None, Some("1000"), Some("1001"), |_| {
            panic!("passwd lookup should not be called when SUDO_GID is set")
        })
        .unwrap();
        assert_eq!(peer.uid(), Uid::new(1000));
        assert_eq!(peer.gid(), Gid::new(1001));

        // When SUDO_UID is set but SUDO_GID is missing, falls back to lookup_gid
        let peer = resolve_allowed_peer(None, None, Some("1000"), None, |uid| {
            assert_eq!(uid, Uid::new(1000));
            Ok(Gid::new(1002))
        })
        .unwrap();
        assert_eq!(peer.gid(), Gid::new(1002));
    }

    #[test]
    fn resolve_allowed_peer_fails_fast_on_missing_zero_invalid_or_unresolvable() {
        assert!(matches!(
            resolve_allowed_peer(None, None, None, None, |_| unreachable!()),
            Err(CliConfigError::MissingAllowedUid)
        ));
        assert!(matches!(
            resolve_allowed_peer(Some(0), Some(1000), None, None, |_| unreachable!()),
            Err(CliConfigError::Peer(PeerError::RootAllowedUid))
        ));
        assert!(matches!(
            resolve_allowed_peer(None, None, Some("0"), Some("0"), |_| unreachable!()),
            Err(CliConfigError::Peer(PeerError::RootAllowedUid))
        ));
        assert!(matches!(
            resolve_allowed_peer(None, None, Some("notanumber"), None, |_| unreachable!()),
            Err(CliConfigError::InvalidSudoUid(_))
        ));
        assert!(matches!(
            resolve_allowed_peer(None, None, Some("1000"), Some("bad"), |_| unreachable!()),
            Err(CliConfigError::InvalidSudoGid(_))
        ));
        assert!(matches!(
            resolve_allowed_peer(Some(1000), None, None, None, |uid| {
                Err(PasswdError::UidNotFound { uid })
            }),
            Err(CliConfigError::Passwd(PasswdError::UidNotFound { uid })) if uid == Uid::new(1000)
        ));
    }

    #[test]
    fn clap_parsing_conflicts_passthrough_and_validations() {
        // --auto conflicts with --auto-only
        let err = Cli::try_parse_from(["rootgate", "serve", "--auto", "5m", "--auto-only", "5m"])
            .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);

        // Valid serve with defaults
        let cli = Cli::try_parse_from(["rootgate", "serve", "--allow-uid", "1000"]).unwrap();
        let Command::Serve(serve) = cli.command else {
            panic!("expected Serve");
        };
        assert_eq!(serve.allow_uid, Some(1000));
        assert_eq!(serve.allow_gid, None);
        assert_eq!(serve.cancel_grace.as_secs(), 3);

        // Invalid duration rejected by clap
        assert!(Cli::try_parse_from(["rootgate", "serve", "--auto", "0s"]).is_err());
        assert!(Cli::try_parse_from(["rootgate", "serve", "--cancel-grace", "61s"]).is_err());

        // `run` flag passthrough (both with and without `--`)
        let cli = Cli::try_parse_from([
            "rootgate",
            "run",
            "-D",
            "/tmp",
            "ls",
            "-la",
            "--color=never",
        ])
        .unwrap();
        let Command::Run(run) = cli.command else {
            panic!("expected Run");
        };
        assert_eq!(run.chdir, Some(PathBuf::from("/tmp")));
        assert_eq!(
            run.command,
            vec![
                OsString::from("ls"),
                OsString::from("-la"),
                OsString::from("--color=never"),
            ]
        );

        let cli =
            Cli::try_parse_from(["rootgate", "run", "--", "grep", "-v", "-E", "foo"]).unwrap();
        let Command::Run(run) = cli.command else {
            panic!("expected Run");
        };
        assert_eq!(
            run.command,
            vec![
                OsString::from("grep"),
                OsString::from("-v"),
                OsString::from("-E"),
                OsString::from("foo"),
            ]
        );

        // Empty command in `run` rejected
        assert!(Cli::try_parse_from(["rootgate", "run"]).is_err());
        assert!(Cli::try_parse_from(["rootgate", "run", "--"]).is_err());
    }
}
