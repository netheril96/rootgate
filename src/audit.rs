//! Fail-closed JSONL audit logging and UTC ISO-8601 timestamp formatting.

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{FileType, Mode, OFlags};
use serde::Serialize;
use thiserror::Error;

use crate::types::{
    ApprovalDecision, ExitOutcome, PeerCred, RequestId, ValidatedCommand, ValidatedCwd,
};

/// Errors opening, serializing, or persisting audit records.
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("failed to open audit log {path:?}: {errno}")]
    OpenFailed {
        path: PathBuf,
        errno: rustix::io::Errno,
    },
    #[error("failed to stat audit log {path:?}: {errno}")]
    StatFailed {
        path: PathBuf,
        errno: rustix::io::Errno,
    },
    #[error("audit log {path:?} is not a regular file")]
    NotRegularFile { path: PathBuf },
    #[error("failed to clear O_NONBLOCK on audit log {path:?}: {errno}")]
    ClearNonBlockFailed {
        path: PathBuf,
        errno: rustix::io::Errno,
    },
    #[error("failed to serialize audit record: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("failed to write audit record: {0}")]
    WriteFailed(#[from] io::Error),
    #[error("audit sink is poisoned after a previous write failure")]
    Poisoned,
}

/// Audit event categories emitted as JSONL records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventKind {
    AuthRejected,
    Requested,
    Decision,
    Completed,
    ModeChanged,
}

/// Process exit outcome representation inside JSONL audit records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AuditOutcome {
    pub kind: &'static str,
    pub value: i32,
}

impl From<ExitOutcome> for AuditOutcome {
    fn from(outcome: ExitOutcome) -> Self {
        match outcome {
            ExitOutcome::Exited(code) => Self {
                kind: "exited",
                value: code,
            },
            ExitOutcome::Signaled(signal) => Self {
                kind: "signaled",
                value: signal,
            },
        }
    }
}

/// Structured JSONL audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditRecord {
    pub ts: String,
    pub event: AuditEventKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<RequestId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer: Option<PeerCred>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub argv: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<AuditOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl AuditRecord {
    fn base(now: SystemTime, event: AuditEventKind) -> Self {
        Self {
            ts: format_utc_timestamp(now),
            event,
            request_id: None,
            peer: None,
            cwd: None,
            argv: None,
            decision: None,
            reason: None,
            outcome: None,
            duration_ms: None,
            detail: None,
        }
    }

    pub fn auth_rejected(
        now: SystemTime,
        peer: Option<PeerCred>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            peer,
            detail: Some(detail.into()),
            ..Self::base(now, AuditEventKind::AuthRejected)
        }
    }

    pub fn requested(
        now: SystemTime,
        request_id: RequestId,
        peer: PeerCred,
        cwd: &ValidatedCwd,
        cmd: &ValidatedCommand,
    ) -> Self {
        Self {
            request_id: Some(request_id),
            peer: Some(peer),
            cwd: Some(cwd.as_str().to_owned()),
            argv: Some(cmd.to_argv_vec()),
            ..Self::base(now, AuditEventKind::Requested)
        }
    }

    pub fn decision(
        now: SystemTime,
        request_id: RequestId,
        peer: PeerCred,
        decision: ApprovalDecision,
    ) -> Self {
        let (decision_str, reason) = match decision {
            ApprovalDecision::Approved => ("approved", None),
            ApprovalDecision::AutoApproved { .. } => ("auto_approved", None),
            ApprovalDecision::Denied(r) => ("denied", Some(r.as_str().to_owned())),
        };
        Self {
            request_id: Some(request_id),
            peer: Some(peer),
            decision: Some(decision_str.to_owned()),
            reason,
            ..Self::base(now, AuditEventKind::Decision)
        }
    }

    pub fn completed(
        now: SystemTime,
        request_id: RequestId,
        peer: PeerCred,
        outcome: ExitOutcome,
        duration_ms: u64,
    ) -> Self {
        Self {
            request_id: Some(request_id),
            peer: Some(peer),
            outcome: Some(AuditOutcome::from(outcome)),
            duration_ms: Some(duration_ms),
            ..Self::base(now, AuditEventKind::Completed)
        }
    }

    pub fn mode_changed(now: SystemTime, detail: impl Into<String>) -> Self {
        Self {
            detail: Some(detail.into()),
            ..Self::base(now, AuditEventKind::ModeChanged)
        }
    }
}

/// Format a `SystemTime` as UTC ISO-8601 with millisecond precision
/// (`YYYY-MM-DDTHH:MM:SS.mmmZ`), safely handling leap years and pre-epoch times.
pub fn format_utc_timestamp(time: SystemTime) -> String {
    let (epoch_secs, millis): (i64, u32) = match time.duration_since(UNIX_EPOCH) {
        Ok(dur) => {
            let secs = i64::try_from(dur.as_secs()).unwrap_or(i64::MAX);
            (secs, dur.subsec_millis())
        }
        Err(err) => {
            let neg = err.duration();
            let neg_secs = i64::try_from(neg.as_secs()).unwrap_or(i64::MAX);
            let neg_nanos = neg.subsec_nanos();
            if neg_nanos == 0 {
                (neg_secs.saturating_neg(), 0)
            } else {
                // Round toward -infinity to align sub-second part into [0, 999].
                let floored_secs = neg_secs.saturating_add(1).saturating_neg();
                let millis = (1_000_000_000u32 - neg_nanos) / 1_000_000;
                (floored_secs, millis)
            }
        }
    };

    let days = epoch_secs.div_euclid(86_400);
    let secs_of_day = epoch_secs.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    if year >= 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
    } else {
        let abs_year = year.unsigned_abs();
        format!("-{abs_year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
    }
}

/// Howard Hinnant's proleptic Gregorian `civil_from_days` algorithm.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

/// Narrow audit sink boundary.
pub trait AuditSink: Send + Sync {
    fn record(&self, event: &AuditRecord) -> Result<(), AuditError>;

    fn is_poisoned(&self) -> bool {
        false
    }
}

/// No-op audit sink used when `--audit-log` is not configured.
#[derive(Debug, Default)]
pub struct NullAuditSink;

impl AuditSink for NullAuditSink {
    fn record(&self, _event: &AuditRecord) -> Result<(), AuditError> {
        Ok(())
    }
}

/// In-memory audit sink for deterministic testing, supporting failure injection
/// and fail-closed poison latching.
#[derive(Debug, Default)]
pub struct MemoryAuditSink {
    records: Mutex<Vec<AuditRecord>>,
    fail_next: AtomicBool,
    poisoned: AtomicBool,
}

impl MemoryAuditSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inject_failure(&self) {
        self.fail_next.store(true, Ordering::SeqCst);
    }

    pub fn records(&self) -> Vec<AuditRecord> {
        self.records
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl AuditSink for MemoryAuditSink {
    fn record(&self, event: &AuditRecord) -> Result<(), AuditError> {
        let Ok(mut guard) = self.records.lock() else {
            self.poisoned.store(true, Ordering::SeqCst);
            return Err(AuditError::Poisoned);
        };
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(AuditError::Poisoned);
        }
        if self.fail_next.swap(false, Ordering::SeqCst) {
            self.poisoned.store(true, Ordering::SeqCst);
            return Err(AuditError::WriteFailed(io::Error::other(
                "injected audit failure",
            )));
        }
        guard.push(event.clone());
        Ok(())
    }

    fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::SeqCst)
    }
}

/// Append-only regular-file JSONL audit sink (`0600`, `O_NOFOLLOW`, `O_CLOEXEC`)
/// with fail-closed poison latching on any runtime write or flush error.
#[derive(Debug)]
pub struct JsonlFileSink {
    file: Mutex<File>,
    poisoned: AtomicBool,
}

impl JsonlFileSink {
    /// Open or create a regular audit log file with `0600` permissions, rejecting
    /// symlinks (`O_NOFOLLOW`) and non-regular files (FIFOs, devices, directories).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let path_ref = path.as_ref();
        let path_buf = path_ref.to_path_buf();

        // Open with O_NONBLOCK so opening a FIFO fails or returns immediately
        // instead of blocking, allowing fstat to reject non-regular files.
        let fd = rustix::fs::open(
            path_ref,
            OFlags::WRONLY
                | OFlags::CREATE
                | OFlags::APPEND
                | OFlags::NOFOLLOW
                | OFlags::CLOEXEC
                | OFlags::NONBLOCK,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|errno| AuditError::OpenFailed {
            path: path_buf.clone(),
            errno,
        })?;

        let stat = rustix::fs::fstat(&fd).map_err(|errno| AuditError::StatFailed {
            path: path_buf.clone(),
            errno,
        })?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(AuditError::NotRegularFile { path: path_buf });
        }

        let flags =
            rustix::fs::fcntl_getfl(&fd).map_err(|errno| AuditError::ClearNonBlockFailed {
                path: path_buf.clone(),
                errno,
            })?;
        rustix::fs::fcntl_setfl(&fd, flags - OFlags::NONBLOCK).map_err(|errno| {
            AuditError::ClearNonBlockFailed {
                path: path_buf,
                errno,
            }
        })?;

        Ok(Self {
            file: Mutex::new(File::from(fd)),
            poisoned: AtomicBool::new(false),
        })
    }

    #[cfg(test)]
    fn from_file_for_test(file: File) -> Self {
        Self {
            file: Mutex::new(file),
            poisoned: AtomicBool::new(false),
        }
    }
}

impl AuditSink for JsonlFileSink {
    fn record(&self, event: &AuditRecord) -> Result<(), AuditError> {
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(AuditError::Poisoned);
        }

        let mut line = serde_json::to_vec(event)?;
        line.push(b'\n');

        let Ok(mut file) = self.file.lock() else {
            self.poisoned.store(true, Ordering::SeqCst);
            return Err(AuditError::Poisoned);
        };

        // Re-check inside the lock so poison latching is strictly serialized with writes.
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(AuditError::Poisoned);
        }

        if let Err(err) = file.write_all(&line).and_then(|()| file.flush()) {
            self.poisoned.store(true, Ordering::SeqCst);
            return Err(AuditError::WriteFailed(err));
        }
        Ok(())
    }

    fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    use crate::types::{DenyReason, Gid, Pid, Uid};
    use tempfile::TempDir;

    fn sample_peer() -> PeerCred {
        PeerCred::new(Pid::new(4242), Uid::new(1000), Gid::new(1000)).unwrap()
    }

    #[test]
    fn utc_timestamp_handles_epoch_leap_years_and_pre_epoch() {
        // Epoch
        assert_eq!(format_utc_timestamp(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");

        // 2000-02-29T12:34:56.789Z (divisible by 400 -> leap year)
        // Days from 1970-01-01 to 2000-02-29: 30*365 + 7 leap days + 31 (Jan) + 28 (Feb) = 11016
        let t_2000 = UNIX_EPOCH
            + Duration::from_secs(11_016 * 86_400 + 12 * 3600 + 34 * 60 + 56)
            + Duration::from_millis(789);
        assert_eq!(format_utc_timestamp(t_2000), "2000-02-29T12:34:56.789Z");

        // 2024-02-29T00:00:00.000Z (divisible by 4 -> leap year)
        // 1970..2024 = 54 years, 13 leap days (72..2020) + 31 + 28 = 19782 days
        let t_2024 = UNIX_EPOCH + Duration::from_secs(19_782 * 86_400);
        assert_eq!(format_utc_timestamp(t_2024), "2024-02-29T00:00:00.000Z");

        // 2100 is NOT a leap year: 2100-02-28 + 1 day == 2100-03-01
        // 1970..2100 = 130 years, 32 leap days (1972..2096 inclusive = (2096-1972)/4 + 1 = 32)
        // 2100-01-01 is day 130*365 + 32 = 47482; 2100-02-28 is 47482 + 31 + 27 = 47540
        let t_2100_feb28 = UNIX_EPOCH + Duration::from_secs(47_540 * 86_400);
        assert_eq!(
            format_utc_timestamp(t_2100_feb28),
            "2100-02-28T00:00:00.000Z"
        );
        let t_2100_mar01 = UNIX_EPOCH + Duration::from_secs(47_541 * 86_400);
        assert_eq!(
            format_utc_timestamp(t_2100_mar01),
            "2100-03-01T00:00:00.000Z"
        );

        // Pre-epoch exact second and sub-second
        let pre_exact = UNIX_EPOCH - Duration::from_secs(86_400);
        assert_eq!(format_utc_timestamp(pre_exact), "1969-12-31T00:00:00.000Z");

        let pre_subsec = UNIX_EPOCH - Duration::from_millis(250);
        assert_eq!(format_utc_timestamp(pre_subsec), "1969-12-31T23:59:59.750Z");
    }

    #[test]
    fn audit_record_jsonl_schema_omits_none_fields() {
        let now = UNIX_EPOCH + Duration::from_secs(100);
        let peer = sample_peer();
        let req_id = RequestId::new(1);
        let cwd = ValidatedCwd::try_from_str("/etc").unwrap();
        let cmd = ValidatedCommand::try_from_argv(vec!["id".to_owned()]).unwrap();

        let requested = AuditRecord::requested(now, req_id, peer, &cwd, &cmd);
        let val: serde_json::Value = serde_json::to_value(&requested).unwrap();
        assert_eq!(val["ts"], "1970-01-01T00:01:40.000Z");
        assert_eq!(val["event"], "requested");
        assert_eq!(val["request_id"], 1);
        assert_eq!(val["peer"]["pid"], 4242);
        assert_eq!(val["peer"]["uid"], 1000);
        assert_eq!(val["peer"]["gid"], 1000);
        assert_eq!(val["cwd"], "/etc");
        assert_eq!(val["argv"], serde_json::json!(["id"]));
        assert!(val.get("decision").is_none());
        assert!(val.get("reason").is_none());
        assert!(val.get("outcome").is_none());

        let approved = AuditRecord::decision(now, req_id, peer, ApprovalDecision::Approved);
        let val: serde_json::Value = serde_json::to_value(&approved).unwrap();
        assert_eq!(val["event"], "decision");
        assert_eq!(val["decision"], "approved");
        assert!(val.get("reason").is_none());

        let auto_approved = AuditRecord::decision(
            now,
            req_id,
            peer,
            ApprovalDecision::AutoApproved {
                remaining: Duration::from_secs(30),
            },
        );
        let val: serde_json::Value = serde_json::to_value(&auto_approved).unwrap();
        assert_eq!(val["event"], "decision");
        assert_eq!(val["decision"], "auto_approved");
        assert!(val.get("reason").is_none());

        let denied = AuditRecord::decision(
            now,
            req_id,
            peer,
            ApprovalDecision::Denied(DenyReason::OperatorDenied),
        );
        let val: serde_json::Value = serde_json::to_value(&denied).unwrap();
        assert_eq!(val["event"], "decision");
        assert_eq!(val["decision"], "denied");
        assert_eq!(val["reason"], "operator_denied");

        let completed = AuditRecord::completed(now, req_id, peer, ExitOutcome::Signaled(9), 250);
        let val: serde_json::Value = serde_json::to_value(&completed).unwrap();
        assert_eq!(val["event"], "completed");
        assert_eq!(val["outcome"]["kind"], "signaled");
        assert_eq!(val["outcome"]["value"], 9);
        assert_eq!(val["duration_ms"], 250);
    }

    #[test]
    fn jsonl_file_sink_creates_0600_and_appends_valid_jsonl() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("audit.jsonl");

        let sink = JsonlFileSink::open(&log_path).unwrap();
        assert!(!sink.is_poisoned());

        let mode = std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "audit log must be created with 0600 mode");

        let r1 = AuditRecord::mode_changed(UNIX_EPOCH, "manual -> auto 15m");
        let r2 = AuditRecord::auth_rejected(UNIX_EPOCH, None, "uid mismatch");
        sink.record(&r1).unwrap();
        sink.record(&r2).unwrap();

        let contents = std::fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(lines.len(), 2);

        let j1: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(j1["event"], "mode_changed");
        assert_eq!(j1["detail"], "manual -> auto 15m");

        let j2: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(j2["event"], "auth_rejected");
        assert_eq!(j2["detail"], "uid mismatch");
    }

    #[test]
    fn jsonl_file_sink_rejects_symlink_fifo_and_directory() {
        let dir = TempDir::new().unwrap();

        // 1. Symlink target rejected (O_NOFOLLOW -> ELOOP)
        let real_file = dir.path().join("real.jsonl");
        std::fs::write(&real_file, b"").unwrap();
        let symlink_path = dir.path().join("link.jsonl");
        std::os::unix::fs::symlink(&real_file, &symlink_path).unwrap();
        let err = JsonlFileSink::open(&symlink_path).unwrap_err();
        assert!(
            matches!(err, AuditError::OpenFailed { errno, .. } if errno == rustix::io::Errno::LOOP),
            "expected ELOOP for symlink, got {err:?}"
        );

        // 2a. FIFO with no reader fails fast without blocking (ENXIO via O_NONBLOCK)
        let fifo_path = dir.path().join("audit.fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo_path,
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let err = JsonlFileSink::open(&fifo_path).unwrap_err();
        assert!(
            matches!(err, AuditError::OpenFailed { errno, .. } if errno == rustix::io::Errno::NXIO),
            "expected ENXIO for readerless FIFO, got {err:?}"
        );

        // 2b. FIFO with an open reader fails fstat S_ISREG check (NotRegularFile)
        let _fifo_reader = rustix::fs::open(
            &fifo_path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let err = JsonlFileSink::open(&fifo_path).unwrap_err();
        assert!(
            matches!(err, AuditError::NotRegularFile { .. }),
            "expected NotRegularFile for FIFO, got {err:?}"
        );

        // 3. Directory rejected
        let err = JsonlFileSink::open(dir.path()).unwrap_err();
        assert!(matches!(err, AuditError::OpenFailed { .. }));
    }

    #[test]
    fn jsonl_file_sink_and_memory_sink_latch_poisoned_fail_closed_on_write_error() {
        let dir = TempDir::new().unwrap();
        let ro_path = dir.path().join("readonly.jsonl");
        std::fs::write(&ro_path, b"").unwrap();
        let ro_file = std::fs::OpenOptions::new()
            .read(true)
            .open(&ro_path)
            .unwrap();
        let sink = JsonlFileSink::from_file_for_test(ro_file);

        let rec = AuditRecord::mode_changed(UNIX_EPOCH, "test");
        assert!(!sink.is_poisoned());
        assert!(matches!(sink.record(&rec), Err(AuditError::WriteFailed(_))));
        assert!(sink.is_poisoned());
        // Subsequent writes fail closed immediately with Poisoned
        assert!(matches!(sink.record(&rec), Err(AuditError::Poisoned)));

        // MemoryAuditSink injectable failure also latches poisoned
        let mem = MemoryAuditSink::new();
        mem.record(&rec).unwrap();
        assert_eq!(mem.records().len(), 1);
        mem.inject_failure();
        assert!(matches!(mem.record(&rec), Err(AuditError::WriteFailed(_))));
        assert!(mem.is_poisoned());
        assert!(matches!(mem.record(&rec), Err(AuditError::Poisoned)));
        assert_eq!(mem.records().len(), 1);
    }
}
