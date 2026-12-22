//! Core validated domain types for `rootgate`.

use std::ffi::OsString;
use std::fmt;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::str::FromStr;
use std::time::Duration;

use rustix::fs::{Dev, FileType, OFlags};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum number of elements in `argv` (including `argv[0]`).
pub const MAX_ARGS: usize = 1024;
/// Maximum byte length of any single argument in `argv`.
pub const MAX_ARG_BYTES: usize = 16 * 1024;
/// Maximum total byte length across all elements in `argv`.
pub const MAX_TOTAL_ARGV_BYTES: usize = 32 * 1024;
/// Maximum byte length of a working directory path.
pub const MAX_CWD_BYTES: usize = 4096;

/// Minimum allowed auto-approve duration (`1s`).
pub const MIN_AUTO_DURATION: Duration = Duration::from_secs(1);
/// Maximum allowed auto-approve duration (`24h`).
pub const MAX_AUTO_DURATION: Duration = Duration::from_secs(24 * 60 * 60);
/// Minimum allowed cancel grace duration (`1s`).
pub const MIN_CANCEL_GRACE: Duration = Duration::from_secs(1);
/// Maximum allowed cancel grace duration (`60s`).
pub const MAX_CANCEL_GRACE: Duration = Duration::from_secs(60);

const PTMX_MAJOR: u32 = 5;
const PTMX_MINOR: u32 = 2;

/// Unix user ID newtype.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Uid(u32);

impl Uid {
    /// The root user ID (`0`).
    pub const ROOT: Self = Self(0);

    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    pub const fn as_raw(self) -> u32 {
        self.0
    }

    pub const fn is_root(self) -> bool {
        self.0 == 0
    }
}

impl fmt::Display for Uid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<u32> for Uid {
    fn from(raw: u32) -> Self {
        Self(raw)
    }
}

impl From<Uid> for u32 {
    fn from(uid: Uid) -> Self {
        uid.0
    }
}

/// Unix group ID newtype.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Gid(u32);

impl Gid {
    /// The root group ID (`0`).
    pub const ROOT: Self = Self(0);

    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    pub const fn as_raw(self) -> u32 {
        self.0
    }
}

impl fmt::Display for Gid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<u32> for Gid {
    fn from(raw: u32) -> Self {
        Self(raw)
    }
}

impl From<Gid> for u32 {
    fn from(gid: Gid) -> Self {
        gid.0
    }
}

/// Process ID newtype.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Pid(i32);

impl Pid {
    pub const fn new(raw: i32) -> Self {
        Self(raw)
    }

    pub const fn as_raw(self) -> i32 {
        self.0
    }
}

impl fmt::Display for Pid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<i32> for Pid {
    fn from(raw: i32) -> Self {
        Self(raw)
    }
}

impl From<Pid> for i32 {
    fn from(pid: Pid) -> Self {
        pid.0
    }
}

/// Monotonically increasing request identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RequestId(u64);

impl RequestId {
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn as_raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<u64> for RequestId {
    fn from(raw: u64) -> Self {
        Self(raw)
    }
}

impl From<RequestId> for u64 {
    fn from(id: RequestId) -> Self {
        id.0
    }
}

/// Errors constructing validated peer identities or credentials.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PeerError {
    #[error("allowed peer UID must be non-zero")]
    RootAllowedUid,
    #[error("peer PID must be positive, got {0}")]
    InvalidPeerPid(i32),
}

/// Configured non-root peer allowed to connect to the broker socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AllowedPeer {
    uid: Uid,
    gid: Gid,
}

impl AllowedPeer {
    /// Construct an `AllowedPeer`, rejecting `uid == 0`.
    pub fn new(uid: Uid, gid: Gid) -> Result<Self, PeerError> {
        if uid.is_root() {
            return Err(PeerError::RootAllowedUid);
        }
        Ok(Self { uid, gid })
    }

    pub const fn uid(self) -> Uid {
        self.uid
    }

    pub const fn gid(self) -> Gid {
        self.gid
    }
}

/// Kernel-verified peer credentials (`SO_PEERCRED`) with guaranteed positive PID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct PeerCred {
    pid: Pid,
    uid: Uid,
    gid: Gid,
}

impl PeerCred {
    /// Construct a `PeerCred`, rejecting `pid <= 0`.
    pub fn new(pid: Pid, uid: Uid, gid: Gid) -> Result<Self, PeerError> {
        if pid.as_raw() <= 0 {
            return Err(PeerError::InvalidPeerPid(pid.as_raw()));
        }
        Ok(Self { pid, uid, gid })
    }

    pub const fn pid(self) -> Pid {
        self.pid
    }

    pub const fn uid(self) -> Uid {
        self.uid
    }

    pub const fn gid(self) -> Gid {
        self.gid
    }
}

/// Errors validating a command `argv`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CommandError {
    #[error("command argv must not be empty")]
    EmptyArgv,
    #[error("command program (argv[0]) must not be empty")]
    EmptyProgram,
    #[error("command argument count {count} exceeds maximum {max}")]
    TooManyArgs { count: usize, max: usize },
    #[error("command argument at index {index} contains an embedded NUL byte")]
    EmbeddedNul { index: usize },
    #[error("command argument at index {index} byte length {len} exceeds maximum {max}")]
    ArgTooLong {
        index: usize,
        len: usize,
        max: usize,
    },
    #[error("command total argv byte length {total} exceeds maximum {max}")]
    TotalArgvTooLong { total: usize, max: usize },
    #[error("command argument at index {index} is not valid UTF-8")]
    NonUtf8Arg { index: usize },
}

/// Validated executable command (`program` and `args`), guaranteed non-empty,
/// NUL-free, valid UTF-8, and within size limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedCommand {
    program: String,
    args: Vec<String>,
}

impl ValidatedCommand {
    /// Validate and construct a `ValidatedCommand` from UTF-8 `argv` elements.
    pub fn try_from_argv(argv: Vec<String>) -> Result<Self, CommandError> {
        if argv.is_empty() {
            return Err(CommandError::EmptyArgv);
        }
        if argv.len() > MAX_ARGS {
            return Err(CommandError::TooManyArgs {
                count: argv.len(),
                max: MAX_ARGS,
            });
        }
        if argv[0].is_empty() {
            return Err(CommandError::EmptyProgram);
        }

        let mut total_bytes: usize = 0;
        for (index, arg) in argv.iter().enumerate() {
            if arg.as_bytes().contains(&0) {
                return Err(CommandError::EmbeddedNul { index });
            }
            if arg.len() > MAX_ARG_BYTES {
                return Err(CommandError::ArgTooLong {
                    index,
                    len: arg.len(),
                    max: MAX_ARG_BYTES,
                });
            }
            total_bytes =
                total_bytes
                    .checked_add(arg.len())
                    .ok_or(CommandError::TotalArgvTooLong {
                        total: usize::MAX,
                        max: MAX_TOTAL_ARGV_BYTES,
                    })?;
            if total_bytes > MAX_TOTAL_ARGV_BYTES {
                return Err(CommandError::TotalArgvTooLong {
                    total: total_bytes,
                    max: MAX_TOTAL_ARGV_BYTES,
                });
            }
        }

        let mut iter = argv.into_iter();
        let Some(program) = iter.next() else {
            return Err(CommandError::EmptyArgv);
        };
        let args = iter.collect();
        Ok(Self { program, args })
    }

    /// Validate and construct a `ValidatedCommand` from raw OS arguments,
    /// rejecting any non-UTF-8 argument fail-fast.
    pub fn try_from_os_args(argv: Vec<OsString>) -> Result<Self, CommandError> {
        if argv.is_empty() {
            return Err(CommandError::EmptyArgv);
        }
        if argv.len() > MAX_ARGS {
            return Err(CommandError::TooManyArgs {
                count: argv.len(),
                max: MAX_ARGS,
            });
        }

        let mut utf8_argv = Vec::with_capacity(argv.len());
        for (index, os_arg) in argv.into_iter().enumerate() {
            let s = os_arg
                .into_string()
                .map_err(|_| CommandError::NonUtf8Arg { index })?;
            utf8_argv.push(s);
        }

        Self::try_from_argv(utf8_argv)
    }

    pub fn program(&self) -> &str {
        &self.program
    }

    pub fn args(&self) -> &[String] {
        &self.args
    }

    /// Iterate over all elements (`program` followed by `args`).
    pub fn argv_iter(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.program.as_str()).chain(self.args.iter().map(String::as_str))
    }

    /// Clone into a flat `Vec<String>` (`[program, args...]`).
    pub fn to_argv_vec(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(1 + self.args.len());
        out.push(self.program.clone());
        out.extend(self.args.iter().cloned());
        out
    }

    pub fn arg_count(&self) -> usize {
        1 + self.args.len()
    }
}

/// Errors validating a working directory path.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CwdError {
    #[error("working directory is not valid UTF-8")]
    NonUtf8,
    #[error("working directory must not be empty")]
    Empty,
    #[error("working directory contains an embedded NUL byte")]
    EmbeddedNul,
    #[error("working directory must be an absolute path")]
    NotAbsolute,
    #[error("working directory byte length {len} exceeds maximum {max}")]
    TooLong { len: usize, max: usize },
}

/// Validated absolute UTF-8 working directory path, guaranteed non-empty,
/// NUL-free, and within `MAX_CWD_BYTES`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedCwd {
    path: String,
}

impl ValidatedCwd {
    /// Validate and construct a `ValidatedCwd` from a UTF-8 string slice.
    pub fn try_from_str(raw: &str) -> Result<Self, CwdError> {
        validate_cwd_str(raw)?;
        Ok(Self {
            path: raw.to_owned(),
        })
    }

    /// Validate and construct a `ValidatedCwd` from an OS `PathBuf`,
    /// rejecting non-UTF-8 paths fail-fast.
    pub fn try_from_path(path: PathBuf) -> Result<Self, CwdError> {
        let raw = path
            .into_os_string()
            .into_string()
            .map_err(|_| CwdError::NonUtf8)?;
        validate_cwd_str(&raw)?;
        Ok(Self { path: raw })
    }

    pub fn as_path(&self) -> &Path {
        Path::new(&self.path)
    }

    pub fn as_str(&self) -> &str {
        &self.path
    }

    pub fn into_path_buf(self) -> PathBuf {
        PathBuf::from(self.path)
    }
}

impl AsRef<Path> for ValidatedCwd {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

impl fmt::Display for ValidatedCwd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn validate_cwd_str(raw: &str) -> Result<(), CwdError> {
    if raw.is_empty() {
        return Err(CwdError::Empty);
    }
    if raw.as_bytes().contains(&0) {
        return Err(CwdError::EmbeddedNul);
    }
    if raw.len() > MAX_CWD_BYTES {
        return Err(CwdError::TooLong {
            len: raw.len(),
            max: MAX_CWD_BYTES,
        });
    }
    if !Path::new(raw).is_absolute() {
        return Err(CwdError::NotAbsolute);
    }
    Ok(())
}

/// Errors parsing or validating human-readable bounded durations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DurationError {
    #[error("duration must not be empty")]
    Empty,
    #[error("invalid duration syntax: {0:?}")]
    InvalidSyntax(String),
    #[error("duplicate or out-of-order duration unit '{0}'")]
    InvalidUnitOrder(char),
    #[error("duration value overflowed")]
    Overflow,
    #[error("duration must be at least {min_secs}s")]
    TooShort { min_secs: u64 },
    #[error("duration exceeds maximum of {max_secs}s")]
    TooLong { max_secs: u64 },
}

/// Validated auto-approve lease duration in `1s..=24h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AutoDuration(Duration);

impl AutoDuration {
    pub fn parse(input: &str) -> Result<Self, DurationError> {
        let duration = parse_human_duration(input)?;
        Self::from_duration(duration)
    }

    pub fn from_duration(duration: Duration) -> Result<Self, DurationError> {
        validate_duration_bounds(duration, MIN_AUTO_DURATION, MAX_AUTO_DURATION).map(Self)
    }

    pub const fn as_duration(self) -> Duration {
        self.0
    }

    pub const fn as_secs(self) -> u64 {
        self.0.as_secs()
    }
}

impl FromStr for AutoDuration {
    type Err = DurationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for AutoDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        format_human_duration(self.0, f)
    }
}

/// Validated cancellation grace period in `1s..=60s`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CancelGrace(Duration);

impl CancelGrace {
    pub fn parse(input: &str) -> Result<Self, DurationError> {
        let duration = parse_human_duration(input)?;
        Self::from_duration(duration)
    }

    pub fn from_duration(duration: Duration) -> Result<Self, DurationError> {
        validate_duration_bounds(duration, MIN_CANCEL_GRACE, MAX_CANCEL_GRACE).map(Self)
    }

    pub const fn as_duration(self) -> Duration {
        self.0
    }

    pub const fn as_secs(self) -> u64 {
        self.0.as_secs()
    }
}

impl FromStr for CancelGrace {
    type Err = DurationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for CancelGrace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        format_human_duration(self.0, f)
    }
}

/// Parse a human-readable duration composed of strictly descending `h`, `m`, `s`
/// components with no whitespace or signs (e.g. `30s`, `15m`, `2h`, `1h30m15s`).
pub fn parse_human_duration(input: &str) -> Result<Duration, DurationError> {
    if input.is_empty() {
        return Err(DurationError::Empty);
    }

    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let mut total_secs: u64 = 0;
    let mut last_rank: Option<u8> = None;

    while pos < bytes.len() {
        let digit_start = pos;
        let mut value: u64 = 0;

        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            let digit = u64::from(bytes[pos] - b'0');
            value = value
                .checked_mul(10)
                .and_then(|v| v.checked_add(digit))
                .ok_or(DurationError::Overflow)?;
            pos += 1;
        }

        if pos == digit_start || pos >= bytes.len() {
            return Err(DurationError::InvalidSyntax(input.to_owned()));
        }

        let unit = bytes[pos] as char;
        let (rank, multiplier): (u8, u64) = match unit {
            'h' => (3, 3600),
            'm' => (2, 60),
            's' => (1, 1),
            _ => return Err(DurationError::InvalidSyntax(input.to_owned())),
        };
        pos += 1;

        if let Some(prev) = last_rank
            && rank >= prev
        {
            return Err(DurationError::InvalidUnitOrder(unit));
        }
        last_rank = Some(rank);

        let component_secs = value
            .checked_mul(multiplier)
            .ok_or(DurationError::Overflow)?;
        total_secs = total_secs
            .checked_add(component_secs)
            .ok_or(DurationError::Overflow)?;
    }

    Ok(Duration::from_secs(total_secs))
}

fn validate_duration_bounds(
    duration: Duration,
    min: Duration,
    max: Duration,
) -> Result<Duration, DurationError> {
    if duration < min {
        return Err(DurationError::TooShort {
            min_secs: min.as_secs(),
        });
    }
    if duration > max {
        return Err(DurationError::TooLong {
            max_secs: max.as_secs(),
        });
    }
    Ok(duration)
}

fn format_human_duration(duration: Duration, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let total_secs = duration.as_secs();
    let millis = duration.subsec_millis();
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;

    if hours > 0 {
        write!(f, "{hours}h")?;
    }
    if mins > 0 {
        write!(f, "{mins}m")?;
    }
    if millis > 0 {
        write!(f, "{secs}.{millis:03}s")?;
    } else if secs > 0 || (hours == 0 && mins == 0) {
        write!(f, "{secs}s")?;
    }
    Ok(())
}

/// Process exit outcome returned by the broker for an executed command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExitOutcome {
    Exited(i32),
    Signaled(i32),
}

impl ExitOutcome {
    /// Map the outcome to a shell-compatible process exit code (`0..=255`).
    ///
    /// - `Exited(0..=255)` -> `code as u8`, else `125`
    /// - `Signaled(1..=127)` -> `(128 + sig) as u8`, else `255`
    pub fn to_process_exit_code(&self) -> u8 {
        match *self {
            Self::Exited(code) => u8::try_from(code).unwrap_or(125),
            Self::Signaled(sig) => {
                if (1..=127).contains(&sig) {
                    u8::try_from(sig).map_or(255, |s| 128 + s)
                } else {
                    255
                }
            }
        }
    }
}

impl fmt::Display for ExitOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exited(code) => write!(f, "exited({code})"),
            Self::Signaled(sig) => write!(f, "signaled({sig})"),
        }
    }
}

/// Reason a command execution request was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenyReason {
    OperatorDenied,
    OperatorClosed,
    AutoWindowExpired,
    QueueFull,
    AuditFailure,
    ServerShuttingDown,
}

impl DenyReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OperatorDenied => "operator_denied",
            Self::OperatorClosed => "operator_closed",
            Self::AutoWindowExpired => "auto_window_expired",
            Self::QueueFull => "queue_full",
            Self::AuditFailure => "audit_failure",
            Self::ServerShuttingDown => "server_shutting_down",
        }
    }
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error parsing a `DenyReason` from a wire/text string.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown deny reason: {0:?}")]
pub struct DenyReasonParseError(pub String);

impl FromStr for DenyReason {
    type Err = DenyReasonParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "operator_denied" => Ok(Self::OperatorDenied),
            "operator_closed" => Ok(Self::OperatorClosed),
            "auto_window_expired" => Ok(Self::AutoWindowExpired),
            "queue_full" => Ok(Self::QueueFull),
            "audit_failure" => Ok(Self::AuditFailure),
            "server_shutting_down" => Ok(Self::ServerShuttingDown),
            other => Err(DenyReasonParseError(other.to_owned())),
        }
    }
}

/// Outcome of the approval step for a command request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    Approved,
    AutoApproved { remaining: Duration },
    Denied(DenyReason),
}

impl ApprovalDecision {
    pub const fn is_approved(&self) -> bool {
        matches!(self, Self::Approved | Self::AutoApproved { .. })
    }
}

/// Which standard I/O stream a received file descriptor corresponds to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StdioStream {
    Stdin,
    Stdout,
    Stderr,
}

impl fmt::Display for StdioStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Stdin => "stdin",
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        };
        f.write_str(name)
    }
}

/// Errors validating `SCM_RIGHTS` standard I/O file descriptors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StdioError {
    #[error("{stream}: failed to read file descriptor status flags: {errno}")]
    GetFlagsFailed {
        stream: StdioStream,
        errno: rustix::io::Errno,
    },
    #[error("{stream}: failed to stat file descriptor: {errno}")]
    StatFailed {
        stream: StdioStream,
        errno: rustix::io::Errno,
    },
    #[error("{stream}: O_PATH file descriptors are not allowed")]
    OPathNotAllowed { stream: StdioStream },
    #[error("{stream}: O_NONBLOCK file descriptors are not allowed")]
    NonBlockingNotAllowed { stream: StdioStream },
    #[error("{stream}: incompatible file descriptor access mode")]
    InvalidAccessMode { stream: StdioStream },
    #[error("{stream}: /dev/ptmx file descriptors are not allowed")]
    PtmxNotAllowed { stream: StdioStream },
    #[error("{stream}: unsupported character device")]
    UnsupportedCharDevice { stream: StdioStream },
    #[error("{stream}: unsupported file type ({file_type})")]
    UnsupportedFileType {
        stream: StdioStream,
        file_type: &'static str,
    },
}

/// Three validated `SCM_RIGHTS` file descriptors safe to attach as child
/// `stdin`, `stdout`, and `stderr`.
#[derive(Debug)]
pub struct ValidatedStdio {
    stdin: OwnedFd,
    stdout: OwnedFd,
    stderr: OwnedFd,
}

impl ValidatedStdio {
    /// Validate all three file descriptors, closing all of them on any error.
    pub fn try_new(stdin: OwnedFd, stdout: OwnedFd, stderr: OwnedFd) -> Result<Self, StdioError> {
        validate_stdio_fd(stdin.as_fd(), StdioStream::Stdin)?;
        validate_stdio_fd(stdout.as_fd(), StdioStream::Stdout)?;
        validate_stdio_fd(stderr.as_fd(), StdioStream::Stderr)?;
        Ok(Self {
            stdin,
            stdout,
            stderr,
        })
    }

    /// Convert the validated file descriptors into `std::process::Stdio` handles.
    pub fn into_stdio(self) -> (Stdio, Stdio, Stdio) {
        (
            Stdio::from(self.stdin),
            Stdio::from(self.stdout),
            Stdio::from(self.stderr),
        )
    }

    /// Unwrap the validated `OwnedFd` triple `(stdin, stdout, stderr)`.
    pub fn into_fds(self) -> (OwnedFd, OwnedFd, OwnedFd) {
        (self.stdin, self.stdout, self.stderr)
    }
}

fn validate_stdio_fd(fd: BorrowedFd<'_>, stream: StdioStream) -> Result<(), StdioError> {
    let flags = rustix::fs::fcntl_getfl(fd)
        .map_err(|errno| StdioError::GetFlagsFailed { stream, errno })?;

    // Reject O_PATH before checking ACCMODE because O_PATH FDs have O_RDONLY (0)
    // in the access-mode bits.
    if flags.contains(OFlags::PATH) {
        return Err(StdioError::OPathNotAllowed { stream });
    }
    if flags.contains(OFlags::NONBLOCK) {
        return Err(StdioError::NonBlockingNotAllowed { stream });
    }

    // Mask with ACCMODE rather than `contains(OFlags::RDONLY)` because O_RDONLY == 0.
    // O_APPEND lies outside ACCMODE and remains permitted for stdout/stderr.
    let accmode = flags & OFlags::ACCMODE;
    let access_ok = match stream {
        StdioStream::Stdin => accmode == OFlags::RDONLY || accmode == OFlags::RDWR,
        StdioStream::Stdout | StdioStream::Stderr => {
            accmode == OFlags::WRONLY || accmode == OFlags::RDWR
        }
    };
    if !access_ok {
        return Err(StdioError::InvalidAccessMode { stream });
    }

    let stat = rustix::fs::fstat(fd).map_err(|errno| StdioError::StatFailed { stream, errno })?;
    match FileType::from_raw_mode(stat.st_mode) {
        FileType::Fifo | FileType::RegularFile | FileType::Socket => Ok(()),
        FileType::CharacterDevice => validate_char_device(fd, stat.st_rdev, stream),
        FileType::Directory => Err(StdioError::UnsupportedFileType {
            stream,
            file_type: "directory",
        }),
        FileType::BlockDevice => Err(StdioError::UnsupportedFileType {
            stream,
            file_type: "block_device",
        }),
        FileType::Symlink => Err(StdioError::UnsupportedFileType {
            stream,
            file_type: "symlink",
        }),
        FileType::Unknown => Err(StdioError::UnsupportedFileType {
            stream,
            file_type: "unknown",
        }),
    }
}

fn validate_char_device(
    fd: BorrowedFd<'_>,
    st_rdev: Dev,
    stream: StdioStream,
) -> Result<(), StdioError> {
    // Reject /dev/ptmx BEFORE checking isatty(fd), because Linux isatty(/dev/ptmx) returns true.
    if is_dev_ptmx(st_rdev) {
        return Err(StdioError::PtmxNotAllowed { stream });
    }
    if is_dev_null(st_rdev) {
        return Ok(());
    }
    if rustix::termios::isatty(fd) {
        return Ok(());
    }
    Err(StdioError::UnsupportedCharDevice { stream })
}

fn is_dev_ptmx(st_rdev: Dev) -> bool {
    if rustix::fs::major(st_rdev) == PTMX_MAJOR && rustix::fs::minor(st_rdev) == PTMX_MINOR {
        return true;
    }
    match rustix::fs::stat("/dev/ptmx") {
        Ok(ptmx_stat) => {
            FileType::from_raw_mode(ptmx_stat.st_mode) == FileType::CharacterDevice
                && st_rdev == ptmx_stat.st_rdev
        }
        Err(_) => false,
    }
}

fn is_dev_null(st_rdev: Dev) -> bool {
    match rustix::fs::stat("/dev/null") {
        Ok(null_stat) => {
            FileType::from_raw_mode(null_stat.st_mode) == FileType::CharacterDevice
                && st_rdev == null_stat.st_rdev
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::fs::OpenOptions;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixStream;
    use tempfile::{NamedTempFile, TempDir};

    #[test]
    fn primitive_newtypes_display_and_serde_transparent() {
        let uid = Uid::new(1000);
        let gid = Gid::new(1001);
        let pid = Pid::new(4242);
        let req = RequestId::new(99);

        assert!(!uid.is_root());
        assert!(Uid::ROOT.is_root());
        assert_eq!(uid.as_raw(), 1000);
        assert_eq!(gid.as_raw(), 1001);
        assert_eq!(pid.as_raw(), 4242);
        assert_eq!(req.as_raw(), 99);

        assert_eq!(uid.to_string(), "1000");
        assert_eq!(gid.to_string(), "1001");
        assert_eq!(pid.to_string(), "4242");
        assert_eq!(req.to_string(), "99");

        assert_eq!(serde_json::to_string(&uid).unwrap(), "1000");
        assert_eq!(serde_json::to_string(&gid).unwrap(), "1001");
        assert_eq!(serde_json::to_string(&pid).unwrap(), "4242");
        assert_eq!(serde_json::to_string(&req).unwrap(), "99");

        let cred = PeerCred::new(pid, uid, gid).unwrap();
        assert_eq!(
            serde_json::to_string(&cred).unwrap(),
            r#"{"pid":4242,"uid":1000,"gid":1001}"#
        );
    }

    #[test]
    fn allowed_peer_rejects_root_uid() {
        assert_eq!(
            AllowedPeer::new(Uid::ROOT, Gid::new(1000)),
            Err(PeerError::RootAllowedUid)
        );
        let peer = AllowedPeer::new(Uid::new(1000), Gid::new(100)).unwrap();
        assert_eq!(peer.uid(), Uid::new(1000));
        assert_eq!(peer.gid(), Gid::new(100));
    }

    #[test]
    fn peer_cred_rejects_non_positive_pid() {
        assert_eq!(
            PeerCred::new(Pid::new(0), Uid::new(1000), Gid::new(1000)),
            Err(PeerError::InvalidPeerPid(0))
        );
        assert_eq!(
            PeerCred::new(Pid::new(-1), Uid::new(1000), Gid::new(1000)),
            Err(PeerError::InvalidPeerPid(-1))
        );
        assert_eq!(
            PeerCred::new(Pid::new(i32::MIN), Uid::new(1000), Gid::new(1000)),
            Err(PeerError::InvalidPeerPid(i32::MIN))
        );
        let cred = PeerCred::new(Pid::new(1), Uid::new(1000), Gid::new(1000)).unwrap();
        assert_eq!(cred.pid(), Pid::new(1));
    }

    #[test]
    fn validated_command_accepts_valid_and_empty_non_program_args() {
        let cmd = ValidatedCommand::try_from_argv(vec![
            "grep".to_owned(),
            String::new(),
            "/etc/hosts".to_owned(),
        ])
        .unwrap();
        assert_eq!(cmd.program(), "grep");
        assert_eq!(cmd.args(), &["", "/etc/hosts"]);
        assert_eq!(cmd.arg_count(), 3);
        assert_eq!(cmd.to_argv_vec(), vec!["grep", "", "/etc/hosts"]);
        assert_eq!(
            cmd.argv_iter().collect::<Vec<_>>(),
            vec!["grep", "", "/etc/hosts"]
        );
    }

    #[test]
    fn validated_command_rejects_empty_argv_and_empty_program() {
        assert_eq!(
            ValidatedCommand::try_from_argv(vec![]),
            Err(CommandError::EmptyArgv)
        );
        assert_eq!(
            ValidatedCommand::try_from_argv(vec![String::new()]),
            Err(CommandError::EmptyProgram)
        );
        assert_eq!(
            ValidatedCommand::try_from_argv(vec![String::new(), "arg".to_owned()]),
            Err(CommandError::EmptyProgram)
        );
    }

    #[test]
    fn validated_command_rejects_nul_bytes() {
        assert_eq!(
            ValidatedCommand::try_from_argv(vec!["echo\0evil".to_owned()]),
            Err(CommandError::EmbeddedNul { index: 0 })
        );
        assert_eq!(
            ValidatedCommand::try_from_argv(vec!["echo".to_owned(), "a\0b".to_owned()]),
            Err(CommandError::EmbeddedNul { index: 1 })
        );
    }

    #[test]
    fn validated_command_arg_count_boundaries() {
        let at_limit: Vec<String> = (0..MAX_ARGS).map(|_| "a".to_owned()).collect();
        let cmd = ValidatedCommand::try_from_argv(at_limit).unwrap();
        assert_eq!(cmd.arg_count(), MAX_ARGS);

        let over_limit: Vec<String> = (0..=MAX_ARGS).map(|_| "a".to_owned()).collect();
        assert_eq!(
            ValidatedCommand::try_from_argv(over_limit),
            Err(CommandError::TooManyArgs {
                count: MAX_ARGS + 1,
                max: MAX_ARGS,
            })
        );
    }

    #[test]
    fn validated_command_single_arg_byte_boundaries() {
        let exact = "x".repeat(MAX_ARG_BYTES);
        let cmd = ValidatedCommand::try_from_argv(vec![exact]).unwrap();
        assert_eq!(cmd.program().len(), MAX_ARG_BYTES);

        let over = "x".repeat(MAX_ARG_BYTES + 1);
        assert_eq!(
            ValidatedCommand::try_from_argv(vec!["echo".to_owned(), over]),
            Err(CommandError::ArgTooLong {
                index: 1,
                len: MAX_ARG_BYTES + 1,
                max: MAX_ARG_BYTES,
            })
        );
    }

    #[test]
    fn validated_command_total_argv_byte_boundaries() {
        // Two MAX_ARG_BYTES args == MAX_TOTAL_ARGV_BYTES (16 KiB * 2 == 32 KiB)
        let exact = vec!["a".repeat(MAX_ARG_BYTES), "b".repeat(MAX_ARG_BYTES)];
        let cmd = ValidatedCommand::try_from_argv(exact).unwrap();
        assert_eq!(
            cmd.program().len() + cmd.args()[0].len(),
            MAX_TOTAL_ARGV_BYTES
        );

        let over = vec![
            "a".repeat(MAX_ARG_BYTES),
            "b".repeat(MAX_ARG_BYTES),
            "c".to_owned(),
        ];
        assert_eq!(
            ValidatedCommand::try_from_argv(over),
            Err(CommandError::TotalArgvTooLong {
                total: MAX_TOTAL_ARGV_BYTES + 1,
                max: MAX_TOTAL_ARGV_BYTES,
            })
        );
    }

    #[test]
    fn validated_command_os_args_rejects_non_utf8_fail_fast() {
        assert_eq!(
            ValidatedCommand::try_from_os_args(vec![]),
            Err(CommandError::EmptyArgv)
        );
        let over_limit: Vec<OsString> = (0..=MAX_ARGS).map(|_| OsString::from("a")).collect();
        assert_eq!(
            ValidatedCommand::try_from_os_args(over_limit),
            Err(CommandError::TooManyArgs {
                count: MAX_ARGS + 1,
                max: MAX_ARGS,
            })
        );

        let bad_prog = OsStr::from_bytes(b"\xff").to_os_string();
        assert_eq!(
            ValidatedCommand::try_from_os_args(vec![bad_prog]),
            Err(CommandError::NonUtf8Arg { index: 0 })
        );

        let bad = OsStr::from_bytes(b"hello\xffworld").to_os_string();
        assert_eq!(
            ValidatedCommand::try_from_os_args(vec![OsString::from("echo"), bad]),
            Err(CommandError::NonUtf8Arg { index: 1 })
        );

        let good = ValidatedCommand::try_from_os_args(vec![
            OsString::from("echo"),
            OsString::from("café"),
        ])
        .unwrap();
        assert_eq!(good.args(), &["café"]);
    }

    #[test]
    fn validated_cwd_boundaries_and_rejections() {
        assert_eq!(ValidatedCwd::try_from_str(""), Err(CwdError::Empty));
        assert_eq!(
            ValidatedCwd::try_from_str("relative/path"),
            Err(CwdError::NotAbsolute)
        );
        assert_eq!(
            ValidatedCwd::try_from_str("./foo"),
            Err(CwdError::NotAbsolute)
        );
        assert_eq!(
            ValidatedCwd::try_from_str("/tmp/\0bad"),
            Err(CwdError::EmbeddedNul)
        );

        let non_utf8 = PathBuf::from(OsStr::from_bytes(b"/tmp/\xfe\xff"));
        assert_eq!(
            ValidatedCwd::try_from_path(non_utf8),
            Err(CwdError::NonUtf8)
        );
        assert_eq!(
            ValidatedCwd::try_from_path(PathBuf::from("relative/utf8")),
            Err(CwdError::NotAbsolute)
        );

        let from_path = ValidatedCwd::try_from_path(PathBuf::from("/var/tmp/with space")).unwrap();
        assert_eq!(from_path.to_string(), "/var/tmp/with space");
        assert_eq!(from_path.as_ref(), Path::new("/var/tmp/with space"));
        assert_eq!(
            from_path.into_path_buf(),
            PathBuf::from("/var/tmp/with space")
        );

        let root = ValidatedCwd::try_from_str("/").unwrap();
        assert_eq!(root.as_str(), "/");
        assert_eq!(root.as_path(), Path::new("/"));

        let at_limit = format!("/{}", "a".repeat(MAX_CWD_BYTES - 1));
        assert_eq!(at_limit.len(), MAX_CWD_BYTES);
        let cwd = ValidatedCwd::try_from_str(&at_limit).unwrap();
        assert_eq!(cwd.as_str().len(), MAX_CWD_BYTES);

        let over_limit = format!("/{}", "a".repeat(MAX_CWD_BYTES));
        assert_eq!(
            ValidatedCwd::try_from_str(&over_limit),
            Err(CwdError::TooLong {
                len: MAX_CWD_BYTES + 1,
                max: MAX_CWD_BYTES,
            })
        );
    }

    #[test]
    fn auto_duration_and_cancel_grace_parsing_and_bounds() {
        assert_eq!(AutoDuration::parse("1s").unwrap().as_secs(), 1);
        assert_eq!(AutoDuration::parse("30s").unwrap().as_secs(), 30);
        assert_eq!(AutoDuration::parse("15m").unwrap().as_secs(), 900);
        assert_eq!(AutoDuration::parse("2h").unwrap().as_secs(), 7200);
        assert_eq!(AutoDuration::parse("1h30m15s").unwrap().as_secs(), 5415);
        assert_eq!(AutoDuration::parse("1h15s").unwrap().as_secs(), 3615);
        assert_eq!(AutoDuration::parse("24h").unwrap().as_secs(), 86_400);
        assert_eq!(AutoDuration::parse("86400s").unwrap().as_secs(), 86_400);
        assert_eq!(
            AutoDuration::parse("1h30m15s").unwrap().to_string(),
            "1h30m15s"
        );
        assert_eq!(AutoDuration::parse("15m").unwrap().to_string(), "15m");
        assert_eq!(AutoDuration::parse("30s").unwrap().to_string(), "30s");

        // AutoDuration bounds
        assert_eq!(
            AutoDuration::parse("0s"),
            Err(DurationError::TooShort { min_secs: 1 })
        );
        assert_eq!(
            AutoDuration::parse("0h0m0s"),
            Err(DurationError::TooShort { min_secs: 1 })
        );
        assert_eq!(
            AutoDuration::from_duration(Duration::from_millis(999)),
            Err(DurationError::TooShort { min_secs: 1 })
        );
        assert_eq!(
            AutoDuration::parse("24h1s"),
            Err(DurationError::TooLong { max_secs: 86_400 })
        );
        assert_eq!(
            AutoDuration::parse("86401s"),
            Err(DurationError::TooLong { max_secs: 86_400 })
        );
        assert_eq!(
            AutoDuration::from_duration(MAX_AUTO_DURATION + Duration::from_nanos(1)),
            Err(DurationError::TooLong { max_secs: 86_400 })
        );

        // CancelGrace bounds (1s..=60s) & Display formatting
        assert_eq!(CancelGrace::parse("1s").unwrap().as_secs(), 1);
        assert_eq!(CancelGrace::parse("60s").unwrap().as_secs(), 60);
        assert_eq!(CancelGrace::parse("1m").unwrap().as_secs(), 60);
        assert_eq!(CancelGrace::parse("45s").unwrap().to_string(), "45s");
        assert_eq!(CancelGrace::parse("1m").unwrap().to_string(), "1m");
        assert_eq!(
            CancelGrace::from_duration(Duration::new(1, 500))
                .unwrap()
                .to_string(),
            "1s"
        );
        assert_eq!(
            CancelGrace::from_duration(Duration::from_millis(1250))
                .unwrap()
                .to_string(),
            "1.250s"
        );
        assert_eq!(
            AutoDuration::from_duration(Duration::new(1, 500))
                .unwrap()
                .to_string(),
            "1s"
        );
        assert_eq!(
            AutoDuration::from_duration(Duration::from_millis(3_661_050))
                .unwrap()
                .to_string(),
            "1h1m1.050s"
        );
        assert_eq!(
            CancelGrace::parse("0s"),
            Err(DurationError::TooShort { min_secs: 1 })
        );
        assert_eq!(
            CancelGrace::parse("61s"),
            Err(DurationError::TooLong { max_secs: 60 })
        );
        assert_eq!(
            CancelGrace::parse("1m1s"),
            Err(DurationError::TooLong { max_secs: 60 })
        );
    }

    #[test]
    fn duration_rejects_malformed_duplicate_negative_whitespace_and_overflow() {
        assert_eq!(AutoDuration::parse(""), Err(DurationError::Empty));
        for bad in [
            "0", "30", "-5s", "+5s", " 5s", "5s ", "1h 30m", "1.5m", "10ms", "1d", "1H", "1M",
            "1S", "s", "1h30", "10s!", "10é",
        ] {
            assert!(
                matches!(
                    AutoDuration::parse(bad),
                    Err(DurationError::InvalidSyntax(_))
                ),
                "expected InvalidSyntax for {bad:?}, got {:?}",
                AutoDuration::parse(bad)
            );
        }

        assert_eq!(
            AutoDuration::parse("1m2m"),
            Err(DurationError::InvalidUnitOrder('m'))
        );
        assert_eq!(
            AutoDuration::parse("10s5s"),
            Err(DurationError::InvalidUnitOrder('s'))
        );
        assert_eq!(
            AutoDuration::parse("30s1m"),
            Err(DurationError::InvalidUnitOrder('m'))
        );
        assert_eq!(
            AutoDuration::parse("1m1h"),
            Err(DurationError::InvalidUnitOrder('h'))
        );

        // Digit accumulation overflow, unit multiply overflow, sum overflow
        assert_eq!(
            AutoDuration::parse("99999999999999999999999s"),
            Err(DurationError::Overflow)
        );
        assert_eq!(
            AutoDuration::parse("18446744073709551615h"),
            Err(DurationError::Overflow)
        );
        assert_eq!(
            AutoDuration::parse("5124095576030431h3600s"),
            Err(DurationError::Overflow)
        );
    }

    #[test]
    fn exit_outcome_clamping() {
        assert_eq!(ExitOutcome::Exited(0).to_process_exit_code(), 0);
        assert_eq!(ExitOutcome::Exited(42).to_process_exit_code(), 42);
        assert_eq!(ExitOutcome::Exited(255).to_process_exit_code(), 255);
        assert_eq!(ExitOutcome::Exited(256).to_process_exit_code(), 125);
        assert_eq!(ExitOutcome::Exited(-1).to_process_exit_code(), 125);
        assert_eq!(ExitOutcome::Exited(i32::MIN).to_process_exit_code(), 125);
        assert_eq!(ExitOutcome::Exited(i32::MAX).to_process_exit_code(), 125);

        assert_eq!(ExitOutcome::Signaled(1).to_process_exit_code(), 129);
        assert_eq!(ExitOutcome::Signaled(9).to_process_exit_code(), 137);
        assert_eq!(ExitOutcome::Signaled(15).to_process_exit_code(), 143);
        assert_eq!(ExitOutcome::Signaled(127).to_process_exit_code(), 255);
        assert_eq!(ExitOutcome::Signaled(128).to_process_exit_code(), 255);
        assert_eq!(ExitOutcome::Signaled(0).to_process_exit_code(), 255);
        assert_eq!(ExitOutcome::Signaled(-9).to_process_exit_code(), 255);
        assert_eq!(ExitOutcome::Signaled(i32::MIN).to_process_exit_code(), 255);
        assert_eq!(ExitOutcome::Signaled(i32::MAX).to_process_exit_code(), 255);
    }

    #[test]
    fn deny_reason_and_approval_decision_representations() {
        let cases = [
            (DenyReason::OperatorDenied, "operator_denied"),
            (DenyReason::OperatorClosed, "operator_closed"),
            (DenyReason::AutoWindowExpired, "auto_window_expired"),
            (DenyReason::QueueFull, "queue_full"),
            (DenyReason::AuditFailure, "audit_failure"),
            (DenyReason::ServerShuttingDown, "server_shutting_down"),
        ];

        for (reason, text) in cases {
            assert_eq!(reason.as_str(), text);
            assert_eq!(reason.to_string(), text);
            assert_eq!(DenyReason::from_str(text).unwrap(), reason);
            assert_eq!(
                serde_json::to_string(&reason).unwrap(),
                format!("\"{text}\"")
            );
            assert_eq!(
                serde_json::from_str::<DenyReason>(&format!("\"{text}\"")).unwrap(),
                reason
            );
        }

        assert!(DenyReason::from_str("unknown").is_err());

        assert!(ApprovalDecision::Approved.is_approved());
        assert!(
            ApprovalDecision::AutoApproved {
                remaining: Duration::from_secs(10),
            }
            .is_approved()
        );
        assert!(!ApprovalDecision::Denied(DenyReason::OperatorDenied).is_approved());
    }

    fn open_dev_null(flags: OFlags) -> OwnedFd {
        rustix::fs::open(
            "/dev/null",
            flags | OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap()
    }

    #[test]
    fn validated_stdio_accepts_pipes_regular_files_append_dev_null_and_socketpair() {
        // 1. Pipes (read end as stdin, write ends as stdout/stderr)
        let (stdin_r, _stdin_w) = std::io::pipe().unwrap();
        let (_stdout_r, stdout_w) = std::io::pipe().unwrap();
        let (_stderr_r, stderr_w) = std::io::pipe().unwrap();
        let validated =
            ValidatedStdio::try_new(stdin_r.into(), stdout_w.into(), stderr_w.into()).unwrap();
        let (_in_s, _out_s, _err_s) = validated.into_stdio();

        // 2. Regular files including O_APPEND on stdout/stderr
        let in_file = NamedTempFile::new().unwrap();
        let out_file = NamedTempFile::new().unwrap();
        let err_file = NamedTempFile::new().unwrap();
        let in_fd: OwnedFd = OpenOptions::new()
            .read(true)
            .open(in_file.path())
            .unwrap()
            .into();
        let out_fd: OwnedFd = OpenOptions::new()
            .append(true)
            .open(out_file.path())
            .unwrap()
            .into();
        let err_fd: OwnedFd = OpenOptions::new()
            .read(true)
            .append(true)
            .open(err_file.path())
            .unwrap()
            .into();
        let validated = ValidatedStdio::try_new(in_fd, out_fd, err_fd).unwrap();
        let (_in_fd, _out_fd, _err_fd) = validated.into_fds();

        // 3. /dev/null (RDONLY for stdin, WRONLY for stdout, RDWR for stderr)
        let validated = ValidatedStdio::try_new(
            open_dev_null(OFlags::RDONLY),
            open_dev_null(OFlags::WRONLY),
            open_dev_null(OFlags::RDWR),
        )
        .unwrap();
        drop(validated);

        // 4. Unix socketpair (O_RDWR)
        let (s1, _p1) = UnixStream::pair().unwrap();
        let (s2, _p2) = UnixStream::pair().unwrap();
        let (s3, _p3) = UnixStream::pair().unwrap();
        let validated = ValidatedStdio::try_new(s1.into(), s2.into(), s3.into()).unwrap();
        drop(validated);
    }

    #[test]
    fn validated_stdio_rejects_wrong_access_modes() {
        // Write-only stdin rejected
        let (_r, w) = std::io::pipe().unwrap();
        assert_eq!(
            ValidatedStdio::try_new(
                w.into(),
                open_dev_null(OFlags::WRONLY),
                open_dev_null(OFlags::WRONLY),
            )
            .unwrap_err(),
            StdioError::InvalidAccessMode {
                stream: StdioStream::Stdin,
            }
        );

        // Read-only stdout rejected
        let (r, _w) = std::io::pipe().unwrap();
        assert_eq!(
            ValidatedStdio::try_new(
                open_dev_null(OFlags::RDONLY),
                r.into(),
                open_dev_null(OFlags::WRONLY),
            )
            .unwrap_err(),
            StdioError::InvalidAccessMode {
                stream: StdioStream::Stdout,
            }
        );

        // Read-only stderr rejected
        let (r, _w) = std::io::pipe().unwrap();
        assert_eq!(
            ValidatedStdio::try_new(
                open_dev_null(OFlags::RDONLY),
                open_dev_null(OFlags::WRONLY),
                r.into(),
            )
            .unwrap_err(),
            StdioError::InvalidAccessMode {
                stream: StdioStream::Stderr,
            }
        );
    }

    #[test]
    fn validated_stdio_rejects_o_nonblock_and_o_path() {
        // O_NONBLOCK on stdin
        let nb = open_dev_null(OFlags::RDONLY | OFlags::NONBLOCK);
        assert_eq!(
            ValidatedStdio::try_new(
                nb,
                open_dev_null(OFlags::WRONLY),
                open_dev_null(OFlags::WRONLY),
            )
            .unwrap_err(),
            StdioError::NonBlockingNotAllowed {
                stream: StdioStream::Stdin,
            }
        );

        // O_NONBLOCK on stdout
        let nb = open_dev_null(OFlags::WRONLY | OFlags::NONBLOCK);
        assert_eq!(
            ValidatedStdio::try_new(
                open_dev_null(OFlags::RDONLY),
                nb,
                open_dev_null(OFlags::WRONLY),
            )
            .unwrap_err(),
            StdioError::NonBlockingNotAllowed {
                stream: StdioStream::Stdout,
            }
        );

        // O_PATH on stdin (would otherwise look like O_RDONLY == 0!)
        let opath = open_dev_null(OFlags::PATH);
        assert_eq!(
            ValidatedStdio::try_new(
                opath,
                open_dev_null(OFlags::WRONLY),
                open_dev_null(OFlags::WRONLY),
            )
            .unwrap_err(),
            StdioError::OPathNotAllowed {
                stream: StdioStream::Stdin,
            }
        );

        // O_PATH on stderr
        let opath = open_dev_null(OFlags::PATH);
        assert_eq!(
            ValidatedStdio::try_new(
                open_dev_null(OFlags::RDONLY),
                open_dev_null(OFlags::WRONLY),
                opath,
            )
            .unwrap_err(),
            StdioError::OPathNotAllowed {
                stream: StdioStream::Stderr,
            }
        );
    }

    #[test]
    fn validated_stdio_rejects_directory_ptmx_and_arbitrary_char_devices() {
        // Directory FD rejected
        let tmp = TempDir::new().unwrap();
        let dir_fd = rustix::fs::open(
            tmp.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        assert_eq!(
            ValidatedStdio::try_new(
                dir_fd,
                open_dev_null(OFlags::WRONLY),
                open_dev_null(OFlags::WRONLY),
            )
            .unwrap_err(),
            StdioError::UnsupportedFileType {
                stream: StdioStream::Stdin,
                file_type: "directory",
            }
        );

        // /dev/ptmx explicitly rejected even though Linux isatty(/dev/ptmx) returns true
        let ptmx_fd = rustix::fs::open(
            "/dev/ptmx",
            OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        assert!(
            rustix::termios::isatty(&ptmx_fd),
            "sanity check: Linux isatty(/dev/ptmx) should be true"
        );
        assert_eq!(
            ValidatedStdio::try_new(
                ptmx_fd,
                open_dev_null(OFlags::WRONLY),
                open_dev_null(OFlags::WRONLY),
            )
            .unwrap_err(),
            StdioError::PtmxNotAllowed {
                stream: StdioStream::Stdin,
            }
        );

        let ptmx_out = rustix::fs::open(
            "/dev/ptmx",
            OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        assert_eq!(
            ValidatedStdio::try_new(
                open_dev_null(OFlags::RDONLY),
                ptmx_out,
                open_dev_null(OFlags::WRONLY),
            )
            .unwrap_err(),
            StdioError::PtmxNotAllowed {
                stream: StdioStream::Stdout,
            }
        );

        // Arbitrary character device (/dev/zero) rejected
        let zero_fd = rustix::fs::open(
            "/dev/zero",
            OFlags::RDONLY | OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        assert_eq!(
            ValidatedStdio::try_new(
                zero_fd,
                open_dev_null(OFlags::WRONLY),
                open_dev_null(OFlags::WRONLY),
            )
            .unwrap_err(),
            StdioError::UnsupportedCharDevice {
                stream: StdioStream::Stdin,
            }
        );
    }
}
