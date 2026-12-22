//! Pure approval policy state machine and operator input parsers.

use std::time::Duration;

use thiserror::Error;
use tokio::time::Instant;

use crate::types::{AutoDuration, DurationError};

/// Behavior when a timed auto-approve window expires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryBehavior {
    /// Revert to interactive per-command manual approval.
    RevertToManual,
    /// Stop accepting new/unapproved requests and initiate clean server shutdown.
    StopAccepting,
}

/// Current approval mode of the broker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalMode {
    Manual,
    AutoUntil {
        expires_at: Instant,
        on_expiry: ExpiryBehavior,
    },
    /// Terminal state after a `StopAccepting` (`--auto-only`) window expires.
    Stopped,
}

/// Result of evaluating the approval policy at a specific monotonic instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyEvaluation {
    AutoApprove { remaining: Duration },
    NeedPrompt,
    ExpiredStop,
}

/// Errors mutating or constructing an `ApprovalPolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyError {
    #[error("cannot modify approval mode while running in auto-only mode")]
    ImmutableStopAcceptingMode,
    #[error("auto-approve expiry timestamp overflowed monotonic clock")]
    InstantOverflow,
}

/// Pure, monotonic-clock approval policy state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalPolicy {
    mode: ApprovalMode,
}

impl ApprovalPolicy {
    /// Construct a policy starting in manual per-command approval mode.
    pub const fn new_manual() -> Self {
        Self {
            mode: ApprovalMode::Manual,
        }
    }

    /// Construct a policy starting with an active timed auto-approve lease.
    pub fn new_auto(
        now: Instant,
        duration: AutoDuration,
        on_expiry: ExpiryBehavior,
    ) -> Result<Self, PolicyError> {
        let expires_at = now
            .checked_add(duration.as_duration())
            .ok_or(PolicyError::InstantOverflow)?;
        Ok(Self {
            mode: ApprovalMode::AutoUntil {
                expires_at,
                on_expiry,
            },
        })
    }

    pub const fn mode(&self) -> ApprovalMode {
        self.mode
    }

    pub const fn is_stop_accepting(&self) -> bool {
        matches!(
            self.mode,
            ApprovalMode::AutoUntil {
                on_expiry: ExpiryBehavior::StopAccepting,
                ..
            } | ApprovalMode::Stopped
        )
    }

    /// Evaluate the policy at `now`, transitioning `RevertToManual` leases back
    /// to `Manual` and `StopAccepting` leases to `Stopped` once `now >= expires_at`.
    pub fn evaluate(&mut self, now: Instant) -> PolicyEvaluation {
        match self.mode {
            ApprovalMode::Manual => PolicyEvaluation::NeedPrompt,
            ApprovalMode::Stopped => PolicyEvaluation::ExpiredStop,
            ApprovalMode::AutoUntil {
                expires_at,
                on_expiry,
            } => {
                if now < expires_at {
                    PolicyEvaluation::AutoApprove {
                        remaining: expires_at.saturating_duration_since(now),
                    }
                } else {
                    match on_expiry {
                        ExpiryBehavior::RevertToManual => {
                            self.mode = ApprovalMode::Manual;
                            PolicyEvaluation::NeedPrompt
                        }
                        ExpiryBehavior::StopAccepting => {
                            self.mode = ApprovalMode::Stopped;
                            PolicyEvaluation::ExpiredStop
                        }
                    }
                }
            }
        }
    }

    /// Start or replace a `RevertToManual` auto-approve lease starting at `now`.
    /// Rejects modifying a `StopAccepting` / `Stopped` (`--auto-only`) policy.
    pub fn enable_auto(
        &mut self,
        now: Instant,
        duration: AutoDuration,
    ) -> Result<Instant, PolicyError> {
        if self.is_stop_accepting() {
            return Err(PolicyError::ImmutableStopAcceptingMode);
        }
        let expires_at = now
            .checked_add(duration.as_duration())
            .ok_or(PolicyError::InstantOverflow)?;
        self.mode = ApprovalMode::AutoUntil {
            expires_at,
            on_expiry: ExpiryBehavior::RevertToManual,
        };
        Ok(expires_at)
    }

    /// Revoke an active `RevertToManual` auto-approve lease at `now`, returning
    /// `true` only if a revocable auto-approve lease was still active (`now < expires_at`).
    ///
    /// Never turns a `StopAccepting` / `Stopped` (`--auto-only`) policy into `Manual`.
    pub fn revoke_auto(&mut self, now: Instant) -> bool {
        match self.mode {
            ApprovalMode::AutoUntil {
                expires_at,
                on_expiry: ExpiryBehavior::RevertToManual,
            } => {
                self.mode = ApprovalMode::Manual;
                now < expires_at
            }
            ApprovalMode::Manual
            | ApprovalMode::Stopped
            | ApprovalMode::AutoUntil {
                on_expiry: ExpiryBehavior::StopAccepting,
                ..
            } => false,
        }
    }

    /// Return the monotonic deadline of an active lease, if any.
    pub const fn next_expiry(&self) -> Option<Instant> {
        match self.mode {
            ApprovalMode::Manual | ApprovalMode::Stopped => None,
            ApprovalMode::AutoUntil { expires_at, .. } => Some(expires_at),
        }
    }

    /// Return the positive remaining duration at `now`, or `None` if manual, stopped, or expired.
    pub fn remaining(&self, now: Instant) -> Option<Duration> {
        match self.mode {
            ApprovalMode::Manual | ApprovalMode::Stopped => None,
            ApprovalMode::AutoUntil { expires_at, .. } => {
                if now < expires_at {
                    Some(expires_at.saturating_duration_since(now))
                } else {
                    None
                }
            }
        }
    }

    /// Human-readable summary of the current approval mode at `now`.
    pub fn mode_summary(&self, now: Instant) -> String {
        match self.mode {
            ApprovalMode::Manual => "manual".to_owned(),
            ApprovalMode::Stopped => "auto-only (expired)".to_owned(),
            ApprovalMode::AutoUntil {
                expires_at,
                on_expiry,
            } => {
                if now < expires_at {
                    let rem = expires_at.saturating_duration_since(now);
                    let secs = rem
                        .as_secs()
                        .saturating_add(u64::from(rem.subsec_nanos() > 0));
                    let label = match on_expiry {
                        ExpiryBehavior::RevertToManual => "auto",
                        ExpiryBehavior::StopAccepting => "auto-only",
                    };
                    format!("{label} ({secs}s remaining)")
                } else {
                    match on_expiry {
                        ExpiryBehavior::RevertToManual => "manual".to_owned(),
                        ExpiryBehavior::StopAccepting => "auto-only (expired)".to_owned(),
                    }
                }
            }
        }
    }
}

/// Parsed operator response to an active approval prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorReply {
    ApproveOnce,
    Deny,
    ApproveAndAuto(AutoDuration),
}

/// Errors parsing an operator reply to a prompt.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ParseReplyError {
    #[error("unrecognized operator reply: {0:?}")]
    Unrecognized(String),
    #[error("missing duration after auto-approve reply")]
    MissingDuration,
    #[error("unexpected trailing arguments in operator reply: {0:?}")]
    UnexpectedTrailing(String),
    #[error("invalid auto-approve duration: {0}")]
    InvalidDuration(#[from] DurationError),
}

/// Parse an interactive operator reply to a displayed approval prompt.
///
/// Empty lines, `n`, and `no` map fail-closed to `Deny`.
/// `y` and `yes` map to `ApproveOnce`.
/// `a <dur>` and `auto <dur>` map to `ApproveAndAuto(dur)`.
pub fn parse_operator_reply(line: &str) -> Result<OperatorReply, ParseReplyError> {
    let trimmed = line.trim_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.is_empty() {
        return Ok(OperatorReply::Deny);
    }

    let mut parts = trimmed.split_ascii_whitespace();
    let Some(first) = parts.next() else {
        return Ok(OperatorReply::Deny);
    };

    match first.to_ascii_lowercase().as_str() {
        "y" | "yes" => {
            if parts.next().is_some() {
                return Err(ParseReplyError::UnexpectedTrailing(trimmed.to_owned()));
            }
            Ok(OperatorReply::ApproveOnce)
        }
        "n" | "no" => {
            if parts.next().is_some() {
                return Err(ParseReplyError::UnexpectedTrailing(trimmed.to_owned()));
            }
            Ok(OperatorReply::Deny)
        }
        "a" | "auto" => {
            let Some(dur_str) = parts.next() else {
                return Err(ParseReplyError::MissingDuration);
            };
            if parts.next().is_some() {
                return Err(ParseReplyError::UnexpectedTrailing(trimmed.to_owned()));
            }
            let duration = AutoDuration::parse(dur_str)?;
            Ok(OperatorReply::ApproveAndAuto(duration))
        }
        _ => Err(ParseReplyError::Unrecognized(trimmed.to_owned())),
    }
}

/// Parsed interactive operator console command entered while idle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleCommand {
    RevokeAuto,
    SetAuto(AutoDuration),
    Status,
    Shutdown,
}

/// Errors parsing an idle operator console command.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ParseConsoleError {
    #[error("unrecognized console command: {0:?}")]
    Unrecognized(String),
    #[error("missing duration after auto command")]
    MissingDuration,
    #[error("unexpected trailing arguments in console command: {0:?}")]
    UnexpectedTrailing(String),
    #[error("invalid auto-approve duration: {0}")]
    InvalidDuration(#[from] DurationError),
}

/// Parse an interactive operator console command entered while no prompt is active.
///
/// Empty/whitespace lines return `Ok(None)`.
pub fn parse_console_command(line: &str) -> Result<Option<ConsoleCommand>, ParseConsoleError> {
    let trimmed = line.trim_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.is_empty() {
        return Ok(None);
    }

    let mut parts = trimmed.split_ascii_whitespace();
    let Some(first) = parts.next() else {
        return Ok(None);
    };

    match first.to_ascii_lowercase().as_str() {
        "s" | "stop" | "m" | "manual" => {
            if parts.next().is_some() {
                return Err(ParseConsoleError::UnexpectedTrailing(trimmed.to_owned()));
            }
            Ok(Some(ConsoleCommand::RevokeAuto))
        }
        "a" | "auto" => {
            let Some(dur_str) = parts.next() else {
                return Err(ParseConsoleError::MissingDuration);
            };
            if parts.next().is_some() {
                return Err(ParseConsoleError::UnexpectedTrailing(trimmed.to_owned()));
            }
            let duration = AutoDuration::parse(dur_str)?;
            Ok(Some(ConsoleCommand::SetAuto(duration)))
        }
        "status" | "?" => {
            if parts.next().is_some() {
                return Err(ParseConsoleError::UnexpectedTrailing(trimmed.to_owned()));
            }
            Ok(Some(ConsoleCommand::Status))
        }
        "q" | "quit" => {
            if parts.next().is_some() {
                return Err(ParseConsoleError::UnexpectedTrailing(trimmed.to_owned()));
            }
            Ok(Some(ConsoleCommand::Shutdown))
        }
        _ => Err(ParseConsoleError::Unrecognized(trimmed.to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_policy_basics() {
        let now = Instant::now();
        let mut policy = ApprovalPolicy::new_manual();

        assert_eq!(policy.mode(), ApprovalMode::Manual);
        assert!(!policy.is_stop_accepting());
        assert_eq!(policy.next_expiry(), None);
        assert_eq!(policy.remaining(now), None);
        assert_eq!(policy.mode_summary(now), "manual");
        assert_eq!(policy.evaluate(now), PolicyEvaluation::NeedPrompt);
        assert!(!policy.revoke_auto(now));
    }

    #[test]
    fn revert_to_manual_exact_monotonic_expiry_boundaries_and_idempotency() {
        let t0 = Instant::now();
        let dur = AutoDuration::parse("10s").unwrap();
        let mut policy = ApprovalPolicy::new_auto(t0, dur, ExpiryBehavior::RevertToManual).unwrap();

        let expires_at = t0 + Duration::from_secs(10);
        assert_eq!(policy.next_expiry(), Some(expires_at));
        assert!(!policy.is_stop_accepting());

        // expires_at - 1ns -> still auto-approved with 1ns remaining
        let before = expires_at - Duration::from_nanos(1);
        assert_eq!(policy.remaining(before), Some(Duration::from_nanos(1)));
        assert_eq!(policy.mode_summary(before), "auto (1s remaining)");
        assert_eq!(
            policy.evaluate(before),
            PolicyEvaluation::AutoApprove {
                remaining: Duration::from_nanos(1),
            }
        );

        // Exactly at expires_at -> reverts to Manual and returns NeedPrompt
        assert_eq!(policy.remaining(expires_at), None);
        assert_eq!(policy.mode_summary(expires_at), "manual");
        assert_eq!(policy.evaluate(expires_at), PolicyEvaluation::NeedPrompt);
        assert_eq!(policy.mode(), ApprovalMode::Manual);
        assert_eq!(policy.next_expiry(), None);

        // Idempotent after transition, both at expires_at + 1ns and even earlier timestamps
        let after = expires_at + Duration::from_nanos(1);
        assert_eq!(policy.evaluate(after), PolicyEvaluation::NeedPrompt);
        assert_eq!(policy.evaluate(before), PolicyEvaluation::NeedPrompt);
        assert!(!policy.revoke_auto(after));
    }

    #[test]
    fn stop_accepting_expiry_boundaries_and_immutability() {
        let t0 = Instant::now();
        let dur = AutoDuration::parse("5s").unwrap();
        let mut policy = ApprovalPolicy::new_auto(t0, dur, ExpiryBehavior::StopAccepting).unwrap();

        let expires_at = t0 + Duration::from_secs(5);
        assert!(policy.is_stop_accepting());
        assert_eq!(policy.next_expiry(), Some(expires_at));

        // expires_at - 1ns -> auto-approved
        let before = expires_at - Duration::from_nanos(1);
        assert_eq!(
            policy.evaluate(before),
            PolicyEvaluation::AutoApprove {
                remaining: Duration::from_nanos(1),
            }
        );
        assert_eq!(policy.mode_summary(before), "auto-only (1s remaining)");

        // Cannot revoke or mutate StopAccepting mode
        assert!(!policy.revoke_auto(before));
        assert_eq!(
            policy.enable_auto(before, AutoDuration::parse("10s").unwrap()),
            Err(PolicyError::ImmutableStopAcceptingMode)
        );
        assert!(policy.is_stop_accepting());

        // At expires_at -> transitions to terminal Stopped state and returns ExpiredStop
        assert_eq!(policy.remaining(expires_at), None);
        assert_eq!(policy.mode_summary(expires_at), "auto-only (expired)");
        assert_eq!(policy.evaluate(expires_at), PolicyEvaluation::ExpiredStop);
        assert_eq!(policy.mode(), ApprovalMode::Stopped);
        assert!(policy.is_stop_accepting());
        assert_eq!(policy.next_expiry(), None);
        assert_eq!(policy.remaining(before), None);
        assert_eq!(policy.mode_summary(before), "auto-only (expired)");

        // Terminal Stopped state stays Stopped and immutable even for earlier timestamps
        assert_eq!(policy.evaluate(before), PolicyEvaluation::ExpiredStop);
        assert_eq!(
            policy.evaluate(expires_at + Duration::from_nanos(1)),
            PolicyEvaluation::ExpiredStop
        );
        assert!(!policy.revoke_auto(before));
        assert_eq!(
            policy.enable_auto(expires_at, AutoDuration::parse("10s").unwrap()),
            Err(PolicyError::ImmutableStopAcceptingMode)
        );
    }

    #[test]
    fn enable_and_revoke_auto_transitions() {
        let t0 = Instant::now();
        let mut policy = ApprovalPolicy::new_manual();

        let exp1 = policy
            .enable_auto(t0, AutoDuration::parse("30s").unwrap())
            .unwrap();
        assert_eq!(exp1, t0 + Duration::from_secs(30));
        assert_eq!(policy.next_expiry(), Some(exp1));
        assert_eq!(
            policy.evaluate(t0 + Duration::from_secs(10)),
            PolicyEvaluation::AutoApprove {
                remaining: Duration::from_secs(20),
            }
        );

        // Replacing active lease extends/changes deadline
        let t1 = t0 + Duration::from_secs(10);
        let exp2 = policy
            .enable_auto(t1, AutoDuration::parse("1m").unwrap())
            .unwrap();
        assert_eq!(exp2, t1 + Duration::from_secs(60));
        assert_eq!(policy.remaining(t1), Some(Duration::from_secs(60)));

        // Live revoke while active returns true and transitions back to manual
        assert!(policy.revoke_auto(t1));
        assert_eq!(policy.mode(), ApprovalMode::Manual);
        assert_eq!(policy.evaluate(t1), PolicyEvaluation::NeedPrompt);
        assert!(!policy.revoke_auto(t1));

        // Revoking at or after expires_at transitions to Manual but returns false
        let exp3 = policy
            .enable_auto(t1, AutoDuration::parse("10s").unwrap())
            .unwrap();
        assert!(!policy.revoke_auto(exp3));
        assert_eq!(policy.mode(), ApprovalMode::Manual);
        assert_eq!(policy.next_expiry(), None);
    }

    #[test]
    fn parse_operator_reply_valid_and_fail_closed_cases() {
        // Deny defaults (empty, whitespace, n, no, case-insensitive, CRLF)
        for line in [
            "",
            "   ",
            "\r\n",
            "\t\r\n",
            "n",
            "N",
            "no",
            "NO",
            "  No \r\n",
        ] {
            assert_eq!(
                parse_operator_reply(line),
                Ok(OperatorReply::Deny),
                "expected Deny for {line:?}"
            );
        }

        // Approve once
        for line in ["y", "Y", "yes", "YES", "  YeS\r\n"] {
            assert_eq!(
                parse_operator_reply(line),
                Ok(OperatorReply::ApproveOnce),
                "expected ApproveOnce for {line:?}"
            );
        }

        // Approve and auto
        assert_eq!(
            parse_operator_reply("a 15m"),
            Ok(OperatorReply::ApproveAndAuto(
                AutoDuration::parse("15m").unwrap()
            ))
        );
        assert_eq!(
            parse_operator_reply("  AUTO\t1h30m \r\n"),
            Ok(OperatorReply::ApproveAndAuto(
                AutoDuration::parse("1h30m").unwrap()
            ))
        );

        // Errors
        assert_eq!(
            parse_operator_reply("a"),
            Err(ParseReplyError::MissingDuration)
        );
        assert_eq!(
            parse_operator_reply("auto   "),
            Err(ParseReplyError::MissingDuration)
        );
        assert!(matches!(
            parse_operator_reply("y extra"),
            Err(ParseReplyError::UnexpectedTrailing(_))
        ));
        assert!(matches!(
            parse_operator_reply("n extra"),
            Err(ParseReplyError::UnexpectedTrailing(_))
        ));
        assert!(matches!(
            parse_operator_reply("a 5m extra"),
            Err(ParseReplyError::UnexpectedTrailing(_))
        ));
        assert!(matches!(
            parse_operator_reply("a 0s"),
            Err(ParseReplyError::InvalidDuration(
                DurationError::TooShort { .. }
            ))
        ));
        assert!(matches!(
            parse_operator_reply("a 25h"),
            Err(ParseReplyError::InvalidDuration(
                DurationError::TooLong { .. }
            ))
        ));
        assert!(matches!(
            parse_operator_reply("maybe"),
            Err(ParseReplyError::Unrecognized(_))
        ));
        // Non-ASCII whitespace does not silently pass as empty/yes
        assert!(matches!(
            parse_operator_reply("\u{00A0}"),
            Err(ParseReplyError::Unrecognized(_))
        ));
    }

    #[test]
    fn parse_console_command_valid_and_invalid_cases() {
        assert_eq!(parse_console_command(""), Ok(None));
        assert_eq!(parse_console_command("   \r\n"), Ok(None));

        for line in ["s", "S", "stop", "STOP", "m", "manual", "  Manual\r\n"] {
            assert_eq!(
                parse_console_command(line),
                Ok(Some(ConsoleCommand::RevokeAuto)),
                "expected RevokeAuto for {line:?}"
            );
        }

        assert_eq!(
            parse_console_command("a 30s"),
            Ok(Some(ConsoleCommand::SetAuto(
                AutoDuration::parse("30s").unwrap()
            )))
        );
        assert_eq!(
            parse_console_command("AUTO 2h\r\n"),
            Ok(Some(ConsoleCommand::SetAuto(
                AutoDuration::parse("2h").unwrap()
            )))
        );

        for line in ["status", "STATUS", "?", "  ?  "] {
            assert_eq!(
                parse_console_command(line),
                Ok(Some(ConsoleCommand::Status))
            );
        }

        for line in ["q", "Q", "quit", "QUIT"] {
            assert_eq!(
                parse_console_command(line),
                Ok(Some(ConsoleCommand::Shutdown))
            );
        }

        assert_eq!(
            parse_console_command("a"),
            Err(ParseConsoleError::MissingDuration)
        );
        assert!(matches!(
            parse_console_command("stop now"),
            Err(ParseConsoleError::UnexpectedTrailing(_))
        ));
        assert!(matches!(
            parse_console_command("a 5m extra"),
            Err(ParseConsoleError::UnexpectedTrailing(_))
        ));
        assert!(matches!(
            parse_console_command("status all"),
            Err(ParseConsoleError::UnexpectedTrailing(_))
        ));
        assert!(matches!(
            parse_console_command("quit now"),
            Err(ParseConsoleError::UnexpectedTrailing(_))
        ));
        assert!(matches!(
            parse_console_command("a bad"),
            Err(ParseConsoleError::InvalidDuration(
                DurationError::InvalidSyntax(_)
            ))
        ));
        assert!(matches!(
            parse_console_command("help"),
            Err(ParseConsoleError::Unrecognized(_))
        ));
    }
}
