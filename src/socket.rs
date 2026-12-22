//! Secure Unix domain socket binding, inode-verified cleanup, `SO_PEERCRED`
//! verification, and raw-byte `/etc/passwd` primary GID resolution.

use std::ffi::{CString, OsStr};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, Dev, FileType, Mode, OFlags};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use thiserror::Error;
use tokio::net::{UnixListener, UnixStream};

use crate::types::{Gid, PeerCred, PeerError, Pid, Uid};

/// Default broker Unix socket path.
pub const DEFAULT_SOCKET_PATH: &str = "/run/rootgate/sock";
/// Maximum byte length of a filesystem Unix socket path (`sun_path` minus NUL).
pub const MAX_SUN_PATH_BYTES: usize = 107;

/// Ownership and permission policy enforced when binding the Unix listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketOwnershipPolicy {
    /// Production `rootgate serve`: root-owned ancestors (`mode & 0o022 == 0`),
    /// dedicated root-owned parent (`0750 root:allowed_gid`, never mutating
    /// existing `0755`/`0770` directories), and `0660 root:allowed_gid` socket.
    RootOwned { allowed_gid: Gid },
    /// Non-root test mode: symlink-free ancestors, current-user-owned `0700`
    /// parent directory, and `0600` socket.
    CurrentUserOnly,
}

/// Errors validating, binding, or securing the Unix domain listener socket.
#[derive(Debug, Error)]
pub enum SocketError {
    #[error("socket path {path:?} must be absolute")]
    RelativePath { path: PathBuf },
    #[error("socket path {path:?} contains invalid path component or missing filename")]
    InvalidPath { path: PathBuf },
    #[error("socket path {path:?} byte length {len} exceeds maximum {max} (sun_path limit)")]
    PathTooLong {
        path: PathBuf,
        len: usize,
        max: usize,
    },
    #[error("socket path contains an embedded NUL byte")]
    EmbeddedNul,
    #[error("ancestor directory {path:?} does not exist")]
    MissingAncestor { path: PathBuf },
    #[error("path component {path:?} is a symlink or not a directory")]
    SymlinkOrNotDirectory { path: PathBuf },
    #[error("ancestor directory {path:?} has unsafe owner uid {uid} (must be root)")]
    UnsafeAncestorOwner { path: PathBuf, uid: u32 },
    #[error(
        "ancestor directory {path:?} has unsafe mode 0{mode:04o} (must not be group/world writable)"
    )]
    UnsafeAncestorMode { path: PathBuf, mode: u32 },
    #[error(
        "parent directory {path:?} has unsafe owner uid {actual_uid} (expected {expected_uid})"
    )]
    UnsafeParentOwner {
        path: PathBuf,
        expected_uid: u32,
        actual_uid: u32,
    },
    #[error(
        "parent directory {path:?} has unsafe mode 0{mode:04o}; refusing to mutate shared directory — use a dedicated subdirectory such as {DEFAULT_SOCKET_PATH}"
    )]
    UnsafeParentMode { path: PathBuf, mode: u32 },
    #[error("existing path {path:?} is not a Unix domain socket")]
    NotASocket { path: PathBuf },
    #[error("socket {path:?} is already in use by a live or busy listener")]
    SocketAlreadyInUse { path: PathBuf },
    #[error("failed to probe existing socket {path:?}: {errno}")]
    ProbeConnectFailed {
        path: PathBuf,
        errno: rustix::io::Errno,
    },
    #[error("filesystem error on {path:?}: {errno}")]
    Fs {
        path: PathBuf,
        errno: rustix::io::Errno,
    },
    #[error("socket I/O error on {path:?}: {source}")]
    Io { path: PathBuf, source: io::Error },
}

/// RAII cleanup guard that unlinks the bound Unix socket only if `(dev, ino)`
/// still matches the socket created by `bind_unix_listener`.
#[derive(Debug)]
pub struct SocketGuard {
    parent_fd: OwnedFd,
    file_name: CString,
    dev: Dev,
    ino: u64,
    path: PathBuf,
}

impl SocketGuard {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        if let Ok(st) =
            rustix::fs::statat(&self.parent_fd, &self.file_name, AtFlags::SYMLINK_NOFOLLOW)
            && st.st_dev == self.dev
            && st.st_ino == self.ino
        {
            let _ = rustix::fs::unlinkat(&self.parent_fd, &self.file_name, AtFlags::empty());
        }
    }
}

/// Validate ancestor directories, create or verify the dedicated parent
/// directory, safely clean up stale sockets (`ECONNREFUSED` only), bind the
/// Unix listener, and apply ownership/permissions.
pub fn bind_unix_listener(
    path: &Path,
    ownership: SocketOwnershipPolicy,
) -> Result<(UnixListener, SocketGuard), SocketError> {
    let raw_bytes = path.as_os_str().as_encoded_bytes();
    if raw_bytes.contains(&0) {
        return Err(SocketError::EmbeddedNul);
    }
    if !path.is_absolute() {
        return Err(SocketError::RelativePath {
            path: path.to_path_buf(),
        });
    }
    if raw_bytes.len() > MAX_SUN_PATH_BYTES {
        return Err(SocketError::PathTooLong {
            path: path.to_path_buf(),
            len: raw_bytes.len(),
            max: MAX_SUN_PATH_BYTES,
        });
    }

    let mut normal_components: Vec<&OsStr> = Vec::new();
    let mut saw_root = false;
    for comp in path.components() {
        match comp {
            Component::RootDir => saw_root = true,
            Component::Normal(seg) => normal_components.push(seg),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(SocketError::InvalidPath {
                    path: path.to_path_buf(),
                });
            }
        }
    }
    if !saw_root || normal_components.is_empty() {
        return Err(SocketError::InvalidPath {
            path: path.to_path_buf(),
        });
    }

    let Some((&sock_os_name, dir_components)) = normal_components.split_last() else {
        return Err(SocketError::InvalidPath {
            path: path.to_path_buf(),
        });
    };
    let sock_name = CString::new(sock_os_name.as_bytes()).map_err(|_| SocketError::EmbeddedNul)?;
    let current_euid = rustix::process::geteuid().as_raw();

    let parent_fd = open_and_validate_parent(dir_components, ownership, current_euid)?;

    // Probe any existing entry BEFORE mutating parent_fd permissions/ownership so
    // a failed bind against a live listener or non-socket never clobbers the parent.
    let existing_state = probe_existing_socket_entry(&parent_fd, &sock_name, path)?;

    if let SocketOwnershipPolicy::RootOwned { .. } = ownership {
        let parent_path = path.parent().unwrap_or_else(|| Path::new("/"));
        rustix::fs::fchmod(&parent_fd, Mode::from_raw_mode(0o700)).map_err(|errno| {
            SocketError::Fs {
                path: parent_path.to_path_buf(),
                errno,
            }
        })?;
        rustix::fs::fchown(
            &parent_fd,
            Some(rustix::fs::Uid::ROOT),
            Some(rustix::fs::Gid::ROOT),
        )
        .map_err(|errno| SocketError::Fs {
            path: parent_path.to_path_buf(),
            errno,
        })?;
    }

    if existing_state == ExistingSocketState::Stale {
        rustix::fs::unlinkat(&parent_fd, &sock_name, AtFlags::empty()).map_err(|errno| {
            SocketError::Fs {
                path: path.to_path_buf(),
                errno,
            }
        })?;
    }

    let std_listener =
        std::os::unix::net::UnixListener::bind(path).map_err(|source| SocketError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    std_listener
        .set_nonblocking(true)
        .map_err(|source| SocketError::Io {
            path: path.to_path_buf(),
            source,
        })?;

    let bound_stat = rustix::fs::statat(&parent_fd, &sock_name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|errno| SocketError::Fs {
            path: path.to_path_buf(),
            errno,
        })?;
    if FileType::from_raw_mode(bound_stat.st_mode) != FileType::Socket {
        return Err(SocketError::NotASocket {
            path: path.to_path_buf(),
        });
    }

    // Construct SocketGuard immediately after binding so any subsequent
    // permission or tokio-conversion failure cleans up our bound socket.
    let guard = SocketGuard {
        parent_fd,
        file_name: sock_name,
        dev: bound_stat.st_dev,
        ino: bound_stat.st_ino,
        path: path.to_path_buf(),
    };

    match ownership {
        SocketOwnershipPolicy::RootOwned { allowed_gid } => {
            let parent_path = path.parent().unwrap_or_else(|| Path::new("/"));
            let raw_gid = rustix::fs::Gid::from_raw(allowed_gid.as_raw());
            rustix::fs::chownat(
                &guard.parent_fd,
                &guard.file_name,
                Some(rustix::fs::Uid::ROOT),
                Some(raw_gid),
                AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(|errno| SocketError::Fs {
                path: path.to_path_buf(),
                errno,
            })?;
            rustix::fs::chmodat(
                &guard.parent_fd,
                &guard.file_name,
                Mode::from_raw_mode(0o660),
                AtFlags::empty(),
            )
            .map_err(|errno| SocketError::Fs {
                path: path.to_path_buf(),
                errno,
            })?;
            rustix::fs::fchown(&guard.parent_fd, Some(rustix::fs::Uid::ROOT), Some(raw_gid))
                .map_err(|errno| SocketError::Fs {
                    path: parent_path.to_path_buf(),
                    errno,
                })?;
            rustix::fs::fchmod(&guard.parent_fd, Mode::from_raw_mode(0o750)).map_err(|errno| {
                SocketError::Fs {
                    path: parent_path.to_path_buf(),
                    errno,
                }
            })?;
        }
        SocketOwnershipPolicy::CurrentUserOnly => {
            rustix::fs::chmodat(
                &guard.parent_fd,
                &guard.file_name,
                Mode::from_raw_mode(0o600),
                AtFlags::empty(),
            )
            .map_err(|errno| SocketError::Fs {
                path: path.to_path_buf(),
                errno,
            })?;
        }
    }

    let listener = UnixListener::from_std(std_listener).map_err(|source| SocketError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    Ok((listener, guard))
}

fn open_and_validate_parent(
    dir_components: &[&OsStr],
    ownership: SocketOwnershipPolicy,
    current_euid: u32,
) -> Result<OwnedFd, SocketError> {
    let mut cur_path = PathBuf::from("/");
    let mut cur_fd = rustix::fs::open(
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| SocketError::Fs {
        path: cur_path.clone(),
        errno,
    })?;

    let root_stat = rustix::fs::fstat(&cur_fd).map_err(|errno| SocketError::Fs {
        path: cur_path.clone(),
        errno,
    })?;

    let Some((parent_name, ancestors)) = dir_components.split_last() else {
        validate_existing_parent_stat(
            &cur_path,
            root_stat.st_uid,
            root_stat.st_mode,
            ownership,
            current_euid,
        )?;
        return Ok(cur_fd);
    };

    validate_ancestor_stat(&cur_path, root_stat.st_uid, root_stat.st_mode, ownership)?;
    for seg in ancestors {
        cur_path.push(seg);
        let next_fd = open_dir_nofollow(&cur_fd, seg, &cur_path, true)?;
        let st = rustix::fs::fstat(&next_fd).map_err(|errno| SocketError::Fs {
            path: cur_path.clone(),
            errno,
        })?;
        validate_ancestor_stat(&cur_path, st.st_uid, st.st_mode, ownership)?;
        cur_fd = next_fd;
    }

    cur_path.push(parent_name);
    match rustix::fs::openat(
        &cur_fd,
        *parent_name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(parent_fd) => {
            let st = rustix::fs::fstat(&parent_fd).map_err(|errno| SocketError::Fs {
                path: cur_path.clone(),
                errno,
            })?;
            validate_existing_parent_stat(
                &cur_path,
                st.st_uid,
                st.st_mode,
                ownership,
                current_euid,
            )?;
            Ok(parent_fd)
        }
        Err(rustix::io::Errno::NOENT) => {
            rustix::fs::mkdirat(&cur_fd, *parent_name, Mode::from_raw_mode(0o700)).map_err(
                |errno| SocketError::Fs {
                    path: cur_path.clone(),
                    errno,
                },
            )?;
            let parent_fd = open_dir_nofollow(&cur_fd, parent_name, &cur_path, false)?;
            let st = rustix::fs::fstat(&parent_fd).map_err(|errno| SocketError::Fs {
                path: cur_path.clone(),
                errno,
            })?;
            validate_existing_parent_stat(
                &cur_path,
                st.st_uid,
                st.st_mode,
                ownership,
                current_euid,
            )?;
            Ok(parent_fd)
        }
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
            Err(SocketError::SymlinkOrNotDirectory { path: cur_path })
        }
        Err(errno) => Err(SocketError::Fs {
            path: cur_path,
            errno,
        }),
    }
}

fn open_dir_nofollow(
    dirfd: &OwnedFd,
    segment: &OsStr,
    full_path: &Path,
    is_ancestor: bool,
) -> Result<OwnedFd, SocketError> {
    rustix::fs::openat(
        dirfd,
        segment,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| match errno {
        rustix::io::Errno::NOENT if is_ancestor => SocketError::MissingAncestor {
            path: full_path.to_path_buf(),
        },
        rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => SocketError::SymlinkOrNotDirectory {
            path: full_path.to_path_buf(),
        },
        other => SocketError::Fs {
            path: full_path.to_path_buf(),
            errno: other,
        },
    })
}

fn validate_ancestor_stat(
    path: &Path,
    st_uid: u32,
    st_mode: u32,
    ownership: SocketOwnershipPolicy,
) -> Result<(), SocketError> {
    match ownership {
        SocketOwnershipPolicy::RootOwned { .. } => {
            if st_uid != 0 {
                return Err(SocketError::UnsafeAncestorOwner {
                    path: path.to_path_buf(),
                    uid: st_uid,
                });
            }
            if (st_mode & 0o022) != 0 {
                return Err(SocketError::UnsafeAncestorMode {
                    path: path.to_path_buf(),
                    mode: st_mode & 0o7777,
                });
            }
            Ok(())
        }
        SocketOwnershipPolicy::CurrentUserOnly => Ok(()),
    }
}

fn validate_existing_parent_stat(
    path: &Path,
    st_uid: u32,
    st_mode: u32,
    ownership: SocketOwnershipPolicy,
    current_euid: u32,
) -> Result<(), SocketError> {
    match ownership {
        SocketOwnershipPolicy::RootOwned { .. } => {
            if st_uid != 0 {
                return Err(SocketError::UnsafeParentOwner {
                    path: path.to_path_buf(),
                    expected_uid: 0,
                    actual_uid: st_uid,
                });
            }
            if (st_mode & 0o027) != 0 {
                return Err(SocketError::UnsafeParentMode {
                    path: path.to_path_buf(),
                    mode: st_mode & 0o7777,
                });
            }
            Ok(())
        }
        SocketOwnershipPolicy::CurrentUserOnly => {
            if st_uid != current_euid {
                return Err(SocketError::UnsafeParentOwner {
                    path: path.to_path_buf(),
                    expected_uid: current_euid,
                    actual_uid: st_uid,
                });
            }
            if (st_mode & 0o077) != 0 {
                return Err(SocketError::UnsafeParentMode {
                    path: path.to_path_buf(),
                    mode: st_mode & 0o7777,
                });
            }
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExistingSocketState {
    Absent,
    Stale,
}

fn probe_existing_socket_entry(
    parent_fd: &OwnedFd,
    sock_name: &CString,
    full_path: &Path,
) -> Result<ExistingSocketState, SocketError> {
    let st = match rustix::fs::statat(parent_fd, sock_name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(rustix::io::Errno::NOENT) => return Ok(ExistingSocketState::Absent),
        Err(errno) => {
            return Err(SocketError::Fs {
                path: full_path.to_path_buf(),
                errno,
            });
        }
    };

    if FileType::from_raw_mode(st.st_mode) != FileType::Socket {
        return Err(SocketError::NotASocket {
            path: full_path.to_path_buf(),
        });
    }

    let probe_fd = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|errno| SocketError::ProbeConnectFailed {
        path: full_path.to_path_buf(),
        errno,
    })?;
    let addr = SocketAddrUnix::new(full_path).map_err(|errno| SocketError::ProbeConnectFailed {
        path: full_path.to_path_buf(),
        errno,
    })?;

    match rustix::net::connect(&probe_fd, &addr) {
        Err(rustix::io::Errno::CONNREFUSED) => Ok(ExistingSocketState::Stale),
        Ok(()) | Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INPROGRESS) => {
            Err(SocketError::SocketAlreadyInUse {
                path: full_path.to_path_buf(),
            })
        }
        Err(errno) => Err(SocketError::ProbeConnectFailed {
            path: full_path.to_path_buf(),
            errno,
        }),
    }
}

/// Errors verifying a connecting Unix socket peer's credentials.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("failed to query SO_PEERCRED: {0}")]
    PeerCredIo(#[from] io::Error),
    #[error("invalid peer credentials: {0}")]
    InvalidCred(#[from] PeerError),
    #[error("unauthorized peer uid {actual} (expected {expected})")]
    UnauthorizedUid {
        expected: Uid,
        actual: Uid,
        peer: PeerCred,
    },
}

/// Narrow boundary for verifying connecting Unix stream peers.
pub trait PeerVerifier: Send + Sync {
    fn verify(&self, stream: &UnixStream) -> Result<PeerCred, AuthError>;
}

/// Kernel `SO_PEERCRED` verifier matching `cred.uid == allowed_uid && cred.pid > 0`
/// (intentionally not requiring `cred.gid == allowed_gid` so supplementary groups work).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoPeerCredVerifier {
    allowed_uid: Uid,
}

impl SoPeerCredVerifier {
    pub const fn new(allowed_uid: Uid) -> Self {
        Self { allowed_uid }
    }

    pub const fn allowed_uid(self) -> Uid {
        self.allowed_uid
    }
}

impl PeerVerifier for SoPeerCredVerifier {
    fn verify(&self, stream: &UnixStream) -> Result<PeerCred, AuthError> {
        let cred = stream.peer_cred()?;
        verify_peer_cred_fields(self.allowed_uid, cred.pid(), cred.uid(), cred.gid())
    }
}

fn verify_peer_cred_fields(
    allowed_uid: Uid,
    pid: Option<i32>,
    uid: u32,
    gid: u32,
) -> Result<PeerCred, AuthError> {
    let raw_pid = pid.unwrap_or(0);
    let peer = PeerCred::new(Pid::new(raw_pid), Uid::new(uid), Gid::new(gid))?;
    if peer.uid() != allowed_uid {
        return Err(AuthError::UnauthorizedUid {
            expected: allowed_uid,
            actual: peer.uid(),
            peer,
        });
    }
    Ok(peer)
}

/// Errors resolving a user's primary GID from `/etc/passwd`.
#[derive(Debug, Error)]
pub enum PasswdError {
    #[error("failed to read /etc/passwd: {0}")]
    Io(#[from] io::Error),
    #[error("uid {uid} not found in /etc/passwd; pass --allow-gid explicitly")]
    UidNotFound { uid: Uid },
    #[error("invalid gid field in /etc/passwd for uid {uid}")]
    InvalidGidField { uid: Uid },
}

/// Resolve the primary GID for `uid` by parsing `/etc/passwd` as raw bytes.
pub fn resolve_primary_gid_from_passwd(uid: Uid) -> Result<Gid, PasswdError> {
    let fd = rustix::fs::open(
        "/etc/passwd",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let mut file = std::fs::File::from(fd);
    let mut bytes = Vec::new();
    io::Read::read_to_end(&mut file, &mut bytes)?;
    parse_primary_gid_from_passwd_bytes(&bytes, uid)
}

/// Pure raw-byte `/etc/passwd` parser tolerant of non-UTF-8 GECOS/name fields.
/// First valid matching UID entry wins.
pub fn parse_primary_gid_from_passwd_bytes(
    contents: &[u8],
    target_uid: Uid,
) -> Result<Gid, PasswdError> {
    for raw_line in contents.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        let mut fields = line.split(|&b| b == b':');
        let (Some(_name), Some(_pw), Some(uid_bytes), Some(gid_bytes)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        // Standard /etc/passwd entries have 7 colon-separated fields (3 remaining).
        if fields.count() != 3 {
            continue;
        }

        let Some(parsed_uid) = std::str::from_utf8(uid_bytes)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };

        if parsed_uid == target_uid.as_raw() {
            let parsed_gid = std::str::from_utf8(gid_bytes)
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
                .ok_or(PasswdError::InvalidGidField { uid: target_uid })?;
            return Ok(Gid::new(parsed_gid));
        }
    }

    Err(PasswdError::UidNotFound { uid: target_uid })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn root_owned_permission_validators_enforce_ancestors_and_dedicated_parent() {
        let policy = SocketOwnershipPolicy::RootOwned {
            allowed_gid: Gid::new(1000),
        };
        let p = Path::new("/run/rootgate");

        // Ancestors: root 0755 OK; group/world writable or non-root rejected
        assert!(validate_ancestor_stat(Path::new("/run"), 0, 0o40755, policy).is_ok());
        assert!(matches!(
            validate_ancestor_stat(Path::new("/tmp"), 0, 0o41777, policy),
            Err(SocketError::UnsafeAncestorMode { mode: 0o1777, .. })
        ));
        assert!(matches!(
            validate_ancestor_stat(Path::new("/run"), 0, 0o40775, policy),
            Err(SocketError::UnsafeAncestorMode { mode: 0o0775, .. })
        ));
        assert!(matches!(
            validate_ancestor_stat(Path::new("/run"), 1000, 0o40755, policy),
            Err(SocketError::UnsafeAncestorOwner { uid: 1000, .. })
        ));

        // Existing parent: root 0700 / 0750 OK; 0755 / 0770 / 0777 / non-root rejected
        assert!(validate_existing_parent_stat(p, 0, 0o40700, policy, 0).is_ok());
        assert!(validate_existing_parent_stat(p, 0, 0o40750, policy, 0).is_ok());
        assert!(matches!(
            validate_existing_parent_stat(p, 0, 0o40755, policy, 0),
            Err(SocketError::UnsafeParentMode { mode: 0o0755, .. })
        ));
        assert!(matches!(
            validate_existing_parent_stat(p, 0, 0o40770, policy, 0),
            Err(SocketError::UnsafeParentMode { mode: 0o0770, .. })
        ));
        assert!(matches!(
            validate_existing_parent_stat(p, 1000, 0o40700, policy, 0),
            Err(SocketError::UnsafeParentOwner {
                expected_uid: 0,
                actual_uid: 1000,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn bind_rejects_relative_dotdot_and_sun_path_over_107() {
        assert!(matches!(
            bind_unix_listener(
                Path::new("rel/sock"),
                SocketOwnershipPolicy::CurrentUserOnly
            ),
            Err(SocketError::RelativePath { .. })
        ));
        assert!(matches!(
            bind_unix_listener(
                Path::new("/tmp/../sock"),
                SocketOwnershipPolicy::CurrentUserOnly
            ),
            Err(SocketError::InvalidPath { .. })
        ));

        // Exact MAX_SUN_PATH_BYTES (107 bytes) succeeds
        let base = TempDir::new().unwrap();
        let parent = base.path().join("r");
        let parent_prefix_len = parent.as_os_str().as_encoded_bytes().len() + 1; // + '/'
        assert!(parent_prefix_len < MAX_SUN_PATH_BYTES);
        let name_len = MAX_SUN_PATH_BYTES - parent_prefix_len;
        let exact_107 = parent.join("s".repeat(name_len));
        assert_eq!(
            exact_107.as_os_str().as_encoded_bytes().len(),
            MAX_SUN_PATH_BYTES
        );
        let (listener, guard) =
            bind_unix_listener(&exact_107, SocketOwnershipPolicy::CurrentUserOnly).unwrap();
        drop(listener);
        drop(guard);

        // MAX_SUN_PATH_BYTES + 1 (108 bytes) rejected
        let exact_108 = format!("/{}", "a".repeat(MAX_SUN_PATH_BYTES));
        assert_eq!(exact_108.len(), MAX_SUN_PATH_BYTES + 1);
        assert!(matches!(
            bind_unix_listener(
                Path::new(&exact_108),
                SocketOwnershipPolicy::CurrentUserOnly
            ),
            Err(SocketError::PathTooLong {
                len: 108,
                max: MAX_SUN_PATH_BYTES,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn bind_rejects_symlink_ancestor_and_unsafe_parent_without_mutating_mode() {
        let base = TempDir::new().unwrap();

        // 1. Symlink in ancestor chain rejected
        let real_dir = base.path().join("real");
        std::fs::create_dir(&real_dir).unwrap();
        std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sym_dir = base.path().join("sym");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();

        let err = bind_unix_listener(
            &sym_dir.join("sub").join("sock"),
            SocketOwnershipPolicy::CurrentUserOnly,
        )
        .unwrap_err();
        assert!(
            matches!(err, SocketError::SymlinkOrNotDirectory { .. }),
            "expected symlink rejection, got {err:?}"
        );

        // 2. Existing 0755 parent directory rejected WITHOUT mutating its permissions
        let shared_0755 = base.path().join("shared_0755");
        std::fs::create_dir(&shared_0755).unwrap();
        std::fs::set_permissions(&shared_0755, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = bind_unix_listener(
            &shared_0755.join("sock"),
            SocketOwnershipPolicy::CurrentUserOnly,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            SocketError::UnsafeParentMode { mode: 0o0755, .. }
        ));
        let mode_after = std::fs::metadata(&shared_0755)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode_after, 0o755,
            "0755 directory mode must remain untouched"
        );

        // 3. Existing 0770 parent directory rejected WITHOUT mutating its permissions
        let shared_0770 = base.path().join("shared_0770");
        std::fs::create_dir(&shared_0770).unwrap();
        std::fs::set_permissions(&shared_0770, std::fs::Permissions::from_mode(0o770)).unwrap();
        let err = bind_unix_listener(
            &shared_0770.join("sock"),
            SocketOwnershipPolicy::CurrentUserOnly,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            SocketError::UnsafeParentMode { mode: 0o0770, .. }
        ));
        let mode_after = std::fs::metadata(&shared_0770)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode_after, 0o770,
            "0770 directory mode must remain untouched"
        );
    }

    #[tokio::test]
    async fn bind_supports_spaces_creates_parent_and_socket_guard_verifies_inode() {
        let base = TempDir::new().unwrap();
        let sock_path = base.path().join("dir with spaces").join("my sock");

        let (listener, guard) =
            bind_unix_listener(&sock_path, SocketOwnershipPolicy::CurrentUserOnly).unwrap();
        assert_eq!(guard.path(), sock_path.as_path());
        assert!(sock_path.exists());
        let sock_mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(sock_mode, 0o600);

        drop(listener);
        drop(guard);
        assert!(
            !sock_path.exists(),
            "SocketGuard drop should unlink bound socket"
        );

        // Inode verification: if the socket is replaced before Drop, guard must NOT unlink it
        let (listener, guard) =
            bind_unix_listener(&sock_path, SocketOwnershipPolicy::CurrentUserOnly).unwrap();
        drop(listener);
        std::fs::remove_file(&sock_path).unwrap();
        std::fs::write(&sock_path, b"replacement").unwrap();
        drop(guard);
        assert!(
            sock_path.exists(),
            "SocketGuard must not unlink a replaced file with a different inode"
        );
        assert_eq!(std::fs::read(&sock_path).unwrap(), b"replacement");
    }

    #[tokio::test]
    async fn bind_handles_stale_socket_live_listener_busy_eagain_and_non_socket() {
        let base = TempDir::new().unwrap();
        let dir = base.path().join("run");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = dir.join("sock");
        let sock_name = CString::new("sock").unwrap();
        let dir_fd = rustix::fs::open(
            &dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();

        // 0. Absent path probes as Absent
        assert_eq!(
            probe_existing_socket_entry(&dir_fd, &sock_name, &sock_path).unwrap(),
            ExistingSocketState::Absent
        );

        // 1. Existing regular file and symlink rejected without unlinking or mutating parent
        std::fs::write(&sock_path, b"keep").unwrap();
        assert!(matches!(
            probe_existing_socket_entry(&dir_fd, &sock_name, &sock_path),
            Err(SocketError::NotASocket { .. })
        ));
        assert!(matches!(
            bind_unix_listener(&sock_path, SocketOwnershipPolicy::CurrentUserOnly),
            Err(SocketError::NotASocket { .. })
        ));
        assert_eq!(std::fs::read(&sock_path).unwrap(), b"keep");
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        std::fs::remove_file(&sock_path).unwrap();

        let sym_target = base.path().join("target_file");
        std::fs::write(&sym_target, b"target").unwrap();
        std::os::unix::fs::symlink(&sym_target, &sock_path).unwrap();
        assert!(matches!(
            bind_unix_listener(&sock_path, SocketOwnershipPolicy::CurrentUserOnly),
            Err(SocketError::NotASocket { .. })
        ));
        assert!(
            sock_path
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink()
        );
        std::fs::remove_file(&sock_path).unwrap();

        // 2. Stale socket (ECONNREFUSED) probes as Stale and is unlinked and replaced cleanly
        let stale = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        drop(stale); // drops fd without unlinking path
        assert!(sock_path.exists());
        assert_eq!(
            probe_existing_socket_entry(&dir_fd, &sock_name, &sock_path).unwrap(),
            ExistingSocketState::Stale
        );
        let (live_listener, live_guard) =
            bind_unix_listener(&sock_path, SocketOwnershipPolicy::CurrentUserOnly).unwrap();

        // 3. Live listener probes as SocketAlreadyInUse and is NOT clobbered (parent untouched)
        assert!(matches!(
            probe_existing_socket_entry(&dir_fd, &sock_name, &sock_path),
            Err(SocketError::SocketAlreadyInUse { .. })
        ));
        assert!(matches!(
            bind_unix_listener(&sock_path, SocketOwnershipPolicy::CurrentUserOnly),
            Err(SocketError::SocketAlreadyInUse { .. })
        ));
        assert!(sock_path.exists());
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        drop(live_listener);
        drop(live_guard);

        // 4. Busy listener (backlog full -> non-blocking connect returns EAGAIN) is NOT clobbered
        let busy_path = dir.join("busy.sock");
        let busy_sock = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let addr = SocketAddrUnix::new(&busy_path).unwrap();
        rustix::net::bind(&busy_sock, &addr).unwrap();
        rustix::net::listen(&busy_sock, 1).unwrap();

        let mut fillers = Vec::new();
        let mut saw_eagain = false;
        for _ in 0..32 {
            let c = rustix::net::socket_with(
                AddressFamily::UNIX,
                SocketType::STREAM,
                SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
                None,
            )
            .unwrap();
            match rustix::net::connect(&c, &addr) {
                Ok(()) => fillers.push(c),
                Err(rustix::io::Errno::AGAIN) => {
                    saw_eagain = true;
                    break;
                }
                Err(e) => panic!("unexpected connect error filling backlog: {e}"),
            }
        }
        assert!(saw_eagain, "failed to fill Unix listener backlog to EAGAIN");

        let before_ino = rustix::fs::stat(&busy_path).unwrap().st_ino;
        assert!(matches!(
            bind_unix_listener(&busy_path, SocketOwnershipPolicy::CurrentUserOnly),
            Err(SocketError::SocketAlreadyInUse { .. })
        ));
        let after_ino = rustix::fs::stat(&busy_path).unwrap().st_ino;
        assert_eq!(
            before_ino, after_ino,
            "busy EAGAIN listener must not be clobbered"
        );
        drop(fillers);
        drop(busy_sock);
    }

    #[tokio::test]
    async fn so_peercred_verifier_match_mismatch_and_invalid_pid() {
        let my_uid = Uid::new(rustix::process::geteuid().as_raw());
        let my_pid = rustix::process::getpid().as_raw_pid();

        let base = TempDir::new().unwrap();
        let sock_path = base.path().join("run").join("peercred.sock");
        let (listener, _guard) =
            bind_unix_listener(&sock_path, SocketOwnershipPolicy::CurrentUserOnly).unwrap();

        let client_task = tokio::spawn({
            let sock_path = sock_path.clone();
            async move { UnixStream::connect(&sock_path).await.unwrap() }
        });
        let (server_stream, _) = listener.accept().await.unwrap();
        let _client_stream = client_task.await.unwrap();

        // Real kernel SO_PEERCRED match
        let verifier = SoPeerCredVerifier::new(my_uid);
        let cred = verifier.verify(&server_stream).unwrap();
        assert_eq!(cred.uid(), my_uid);
        assert_eq!(cred.pid(), Pid::new(my_pid));

        // Real kernel SO_PEERCRED UID mismatch
        let wrong_uid = Uid::new(my_uid.as_raw().wrapping_add(1));
        let mismatch_verifier = SoPeerCredVerifier::new(wrong_uid);
        assert!(matches!(
            mismatch_verifier.verify(&server_stream),
            Err(AuthError::UnauthorizedUid { expected, actual, .. })
                if expected == wrong_uid && actual == my_uid
        ));

        // Pure credential field checks: pid <= 0 / None rejected, supplementary GID allowed
        assert!(matches!(
            verify_peer_cred_fields(Uid::new(1000), None, 1000, 1000),
            Err(AuthError::InvalidCred(PeerError::InvalidPeerPid(0)))
        ));
        assert!(matches!(
            verify_peer_cred_fields(Uid::new(1000), Some(0), 1000, 1000),
            Err(AuthError::InvalidCred(PeerError::InvalidPeerPid(0)))
        ));
        assert!(matches!(
            verify_peer_cred_fields(Uid::new(1000), Some(-5), 1000, 1000),
            Err(AuthError::InvalidCred(PeerError::InvalidPeerPid(-5)))
        ));
        let cred_diff_gid = verify_peer_cred_fields(Uid::new(1000), Some(123), 1000, 42).unwrap();
        assert_eq!(cred_diff_gid.gid(), Gid::new(42));
    }

    #[test]
    fn raw_byte_passwd_parser_handles_non_utf8_gecos_malformed_lines_and_first_match_wins() {
        let mut passwd = Vec::new();
        passwd.extend_from_slice(b"# comment line\n");
        passwd.extend_from_slice(b"\n");
        passwd.extend_from_slice(b"malformed:only:three\n");
        passwd.extend_from_slice(b"baduid:x:notanumber:100:bad:/:/bin/sh\n");
        // Non-UTF-8 bytes in GECOS field
        passwd
            .extend_from_slice(b"alice:x:1000:1001:Alice \xff\xfe Smith:/home/alice:/bin/bash\r\n");
        // Duplicate UID 1000 -> first matching entry (1001) must win
        passwd.extend_from_slice(b"alice2:x:1000:2002:Dup:/home/alice2:/bin/bash\n");
        passwd.extend_from_slice(b"badgid:x:1005:oops:Bad GID:/home/bad:/bin/sh\n");

        assert_eq!(
            parse_primary_gid_from_passwd_bytes(&passwd, Uid::new(1000)).unwrap(),
            Gid::new(1001)
        );
        assert!(matches!(
            parse_primary_gid_from_passwd_bytes(&passwd, Uid::new(9999)),
            Err(PasswdError::UidNotFound { uid }) if uid == Uid::new(9999)
        ));
        assert!(matches!(
            parse_primary_gid_from_passwd_bytes(&passwd, Uid::new(1005)),
            Err(PasswdError::InvalidGidField { uid }) if uid == Uid::new(1005)
        ));

        // Real /etc/passwd lookup for root (uid 0)
        assert_eq!(
            resolve_primary_gid_from_passwd(Uid::ROOT).unwrap(),
            Gid::ROOT
        );
    }
}
