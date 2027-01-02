// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Pure rules of MLS-SPEC r1.1 section 2 that the host and the clients apply: settling delay and
//! late warnings (R3-H1, O7), token-epoch roll acceptance (H1), `appended_at` checks (R3-L1), commit
//! pacing limits and the commit election order (`rf-lg-elect-v1`, windows of 3 every 60 s).
//! Times are milliseconds on the caller's clock (the debug clock in real runs).

use ramflux_protocol::domain::LG_ELECT_V1;

use super::LgError;
use super::codec::Enc;
use super::ids::LEAF_CAP;

/// `A + 0 s`: artificial epoch-opening privacy delay disabled per owner directive.
pub const SETTLE_ROLL_DELAY_MS: u64 = 0;
/// `r + 0 s`: artificial post-reply settling delay disabled per owner directive.
pub const SETTLE_REPLY_DELAY_MS: u64 = 0;
/// Clock-skew allowance [assumption; P3 records skew].
pub const SKEW_MS: u64 = 30_000;
/// Upper bound of the per-client per-epoch uniform draw (disabled: `0 ms`).
pub const ROLL_U_MAX_MS: u64 = 0;
/// Maximum normal host response window for a token batch request (`30 s`).
const LATE_REPLY_WINDOW_MS: u64 = SKEW_MS;
const MAX_LEDGER_RECORDS: usize = 64;

/// Instant at which a token of epoch `te` may be spent (no artificial hold when delays are `0`).
#[must_use]
pub const fn settle_at_ms(reply_received_ms: u64, roll_appended_at_ms: u64, _u_ms: u64) -> u64 {
    let own = reply_received_ms.saturating_add(SETTLE_REPLY_DELAY_MS);
    let common = roll_appended_at_ms.saturating_add(SETTLE_ROLL_DELAY_MS);
    if own >= common { own } else { common }
}

/// The roll entry arrived later than `A + 30 s`: "group host is behaving unusually".
#[must_use]
pub const fn late_roll(roll_appended_at_ms: u64, received_ms: u64) -> bool {
    received_ms > roll_appended_at_ms.saturating_add(SKEW_MS)
}

/// A token batch reply arrived later than `request_sent_ms + 30 s`: same warning.
#[must_use]
pub const fn late_reply(request_sent_ms: u64, reply_received_ms: u64) -> bool {
    reply_received_ms.saturating_sub(request_sent_ms) > LATE_REPLY_WINDOW_MS
}

/// `appended_at` must be non-decreasing in `log_seq` and at most local receipt + 30 s.
#[must_use]
pub fn appended_at_ok(previous_ms: Option<u64>, this_ms: u64, receipt_ms: u64) -> bool {
    previous_ms.is_none_or(|prev| this_ms >= prev) && this_ms <= receipt_ms.saturating_add(SKEW_MS)
}

/// Reason of a `token_epoch` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollKind {
    RevokeAdmin,
    RevokeLeave,
    Daily,
    SpentFull,
}

impl RollKind {
    const fn is_revoke(self) -> bool {
        matches!(self, Self::RevokeAdmin | Self::RevokeLeave)
    }

    /// Wire code.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::RevokeAdmin => 1,
            Self::RevokeLeave => 2,
            Self::Daily => 3,
            Self::SpentFull => 4,
        }
    }

    /// # Errors
    /// Refuses an unknown code.
    pub fn from_code(code: u8) -> Result<Self, LgError> {
        match code {
            1 => Ok(Self::RevokeAdmin),
            2 => Ok(Self::RevokeLeave),
            3 => Ok(Self::Daily),
            4 => Ok(Self::SpentFull),
            _ => Err(LgError::Format("roll kind")),
        }
    }
}

/// One accepted or candidate roll.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollRecord {
    pub kind: RollKind,
    pub started_at_ms: u64,
    /// Every `ref_seqs` entry is a valid removal/ban/leave (leavers >= 24 h old), checked by the
    /// caller against the log.
    pub refs_valid: bool,
}

/// Why a roll fails its rule ("the group host is behaving unusually"; no refill).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollRefusal {
    BadReferences,
}

/// Client-side history of accepted rolls for the roll table.
#[derive(Debug, Default)]
pub struct RollWindow {
    accepted: Vec<RollRecord>,
}

impl RollWindow {
    #[must_use]
    pub const fn new() -> Self {
        Self { accepted: Vec::new() }
    }

    /// Accepted rolls (client-state export).
    #[must_use]
    pub fn records(&self) -> &[RollRecord] {
        &self.accepted
    }

    /// Restores a window from [`Self::records`].
    #[must_use]
    pub const fn from_records(accepted: Vec<RollRecord>) -> Self {
        Self { accepted }
    }

    /// Checks `candidate` against the roll reference rule and records it when it passes.
    ///
    /// # Errors
    /// Returns [`RollRefusal::BadReferences`] when a revoke roll carries invalid log references.
    pub fn accept(&mut self, candidate: RollRecord) -> Result<(), RollRefusal> {
        if candidate.kind.is_revoke() && !candidate.refs_valid {
            return Err(RollRefusal::BadReferences);
        }
        self.accepted.push(candidate);
        if self.accepted.len() > 4 * MAX_LEDGER_RECORDS {
            let drop = self.accepted.len() - 2 * MAX_LEDGER_RECORDS;
            self.accepted.drain(..drop);
        }
        Ok(())
    }
}

/// Groups with fewer leaves than this skip the token privacy delay (O7).
pub const PRIVACY_DELAY_MIN_LEAVES: u32 = 50;
/// Adds in one commit (spec 2.7).
pub const MAX_ADDS_PER_COMMIT: usize = 100;
/// Election candidates tried per window (spec 2.4).
pub const ELECT_WINDOW_SIZE: usize = 3;
/// Election window length (L5).
pub const ELECT_WINDOW_MS: u64 = 60_000;

/// Whether the token privacy delay applies to a group whose tree has `leaf_count` leaves
/// (disabled: posts and mutations send immediately without `delayed_privacy` hold).
#[must_use]
pub const fn privacy_delay_applies(_leaf_count: u32) -> bool {
    false
}

/// A member device that may commit pending joins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElectCandidate {
    pub leaf: u32,
    pub admin: bool,
}

/// `rank = BLAKE3("rf-lg-elect-v1" ‖ group_id ‖ I2OSP(epoch, 8) ‖ I2OSP(leaf, 4))`.
#[must_use]
pub fn election_rank(group_id: &[u8; 32], epoch: u64, leaf: u32) -> [u8; 32] {
    let mut enc = Enc::new(LG_ELECT_V1.as_bytes());
    enc.fixed(group_id).u64(epoch).u32(leaf);
    *blake3::hash(&enc.finish()).as_bytes()
}

/// Election order: admins first, then ascending [`election_rank`]; ties break by leaf index.
///
/// # Errors
/// Refuses more candidates than the leaf cap.
pub fn election_order(
    group_id: &[u8; 32],
    epoch: u64,
    candidates: &[ElectCandidate],
) -> Result<Vec<ElectCandidate>, LgError> {
    if candidates.len() > usize::try_from(LEAF_CAP).unwrap_or(usize::MAX) {
        return Err(LgError::Format("election candidates"));
    }
    let mut ranked: Vec<(bool, [u8; 32], ElectCandidate)> =
        candidates.iter().map(|c| (!c.admin, election_rank(group_id, epoch, c.leaf), *c)).collect();
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.leaf.cmp(&b.2.leaf)));
    Ok(ranked.into_iter().map(|(_, _, c)| c).collect())
}

/// Milliseconds after the commit became possible at which the candidate at `position` in
/// [`election_order`] may commit (windows of [`ELECT_WINDOW_SIZE`] every [`ELECT_WINDOW_MS`]).
#[must_use]
pub fn election_delay_ms(position: usize) -> u64 {
    let window = u64::try_from(position / ELECT_WINDOW_SIZE).unwrap_or(u64::MAX);
    window.saturating_mul(ELECT_WINDOW_MS)
}

/// Largest inline `card_json`, and the largest post body (the top padding class).
pub const CARD_JSON_MAX: usize = 64 * 1024;
/// Post plaintext padding classes (the client pads inside the MLS ciphertext; the host sees only
/// the class).
pub const POST_PAD_CLASSES: [usize; 5] = [256, 1024, 4 * 1024, 16 * 1024, 64 * 1024];

/// The padded length of a post body of `len` bytes: the smallest class that holds it, `None` above
/// 64 KiB (then the content must be an attachment).
#[must_use]
pub fn post_padded_len(len: usize) -> Option<usize> {
    POST_PAD_CLASSES.iter().copied().find(|class| *class >= len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn revoke(kind: RollKind, at: u64) -> RollRecord {
        RollRecord { kind, started_at_ms: at, refs_valid: true }
    }

    #[test]
    fn roll_window_accepts_back_to_back_rolls_and_refuses_bad_references() {
        let mut window = RollWindow::new();
        for at in 0..10 {
            assert_eq!(window.accept(revoke(RollKind::RevokeAdmin, at)), Ok(()));
            assert_eq!(window.accept(revoke(RollKind::RevokeLeave, at)), Ok(()));
            assert_eq!(window.accept(revoke(RollKind::Daily, at)), Ok(()));
            assert_eq!(window.accept(revoke(RollKind::SpentFull, at)), Ok(()));
        }
        let mut bad = revoke(RollKind::RevokeLeave, 100);
        bad.refs_valid = false;
        assert_eq!(window.accept(bad), Err(RollRefusal::BadReferences), "bad references");

        for at in 0..300 {
            assert_eq!(window.accept(revoke(RollKind::SpentFull, at)), Ok(()));
        }
        assert!(
            window.records().len() <= 4 * MAX_LEDGER_RECORDS,
            "roll window stays bounded in memory"
        );
    }

    #[test]
    fn post_bodies_pad_to_the_smallest_class() {
        assert_eq!(post_padded_len(0), Some(256), "empty body");
        assert_eq!(post_padded_len(256), Some(256), "exactly the first class");
        assert_eq!(post_padded_len(257), Some(1024), "one over");
        assert_eq!(post_padded_len(16 * 1024), Some(16 * 1024), "16 KiB");
        assert_eq!(post_padded_len(16 * 1024 + 1), Some(64 * 1024), "just over 16 KiB");
        assert_eq!(post_padded_len(64 * 1024), Some(64 * 1024), "64 KiB");
        assert_eq!(post_padded_len(64 * 1024 + 1), None, "over 64 KiB is not a post");
    }

    #[test]
    fn late_roll_flags_only_past_thirty_second_skew_budget() {
        let roll_at = 1_700_000_000_000;
        assert!(!late_roll(roll_at, roll_at), "immediate roll delivery is timely");
        assert!(
            !late_roll(roll_at, roll_at + SKEW_MS),
            "delivery at the exact 30 s skew boundary is timely"
        );
        assert!(
            late_roll(roll_at, roll_at + SKEW_MS + 1),
            "delivery 1 ms past the 30 s skew boundary is late"
        );
    }

    #[test]
    fn late_reply_measures_request_elapsed_time_not_epoch_age() {
        let roll_at = 1_700_000_000_000;
        let hours_into_epoch = roll_at + 10 * 60 * 60 * 1000;
        assert!(
            !late_reply(hours_into_epoch, hours_into_epoch + 50),
            "50 ms token reply hours into an epoch must not trigger late_reply"
        );
        assert!(
            !late_reply(hours_into_epoch, hours_into_epoch + SKEW_MS),
            "reply at the exact 30 s request window is timely"
        );
        assert!(
            late_reply(hours_into_epoch, hours_into_epoch + SKEW_MS + 1),
            "reply 1 ms over the 30 s request window triggers late_reply"
        );
        assert!(
            !late_reply(hours_into_epoch + 100, hours_into_epoch),
            "clock clamp with received <= sent must not underflow into a false warning"
        );
    }
}
