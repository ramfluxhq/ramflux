// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Process-wide byte budget for partly read inbound gateway frames. A frame body grows in steps
//! as its bytes arrive, and every step is charged before it is allocated, so a peer must send
//! at least half of what it holds. A step that does not fit fails the read and the caller closes
//! the connection or stream; the charge is returned when the frame completes or its read is
//! dropped. Only a gateway installs a budget; without one frames are read uncharged.
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::TransportError;

/// The first step of a frame body; later steps double what is already held.
const FIRST_STEP_BYTES: usize = 64 * 1024;

pub(crate) struct Budget {
    limit: usize,
    held: AtomicUsize,
    on_refusal: fn(),
}

static BUDGET: OnceLock<Budget> = OnceLock::new();

/// Installs this process's inbound frame budget. `on_refusal` runs once for every frame read the
/// budget fails.
///
/// # Errors
/// Returns an error when `limit` is below the largest single frame, or when a different budget
/// is already installed.
pub fn install_inbound_frame_budget(limit: usize, on_refusal: fn()) -> Result<(), TransportError> {
    let largest =
        crate::MAX_GATEWAY_FRAME_BYTES.max(ramflux_protocol::custody::MAX_CUSTODY_FRAME_BYTES);
    if limit < largest {
        return Err(invalid(format!(
            "inbound frame budget {limit} is below the largest frame {largest}"
        )));
    }
    let installed = BUDGET.get_or_init(|| Budget { limit, held: AtomicUsize::new(0), on_refusal });
    if installed.limit != limit {
        return Err(invalid("a different inbound frame budget is already installed".to_owned()));
    }
    Ok(())
}

fn invalid(message: String) -> TransportError {
    TransportError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, message))
}

impl Budget {
    #[cfg(test)]
    fn new(limit: usize) -> Self {
        Self { limit, held: AtomicUsize::new(0), on_refusal: || {} }
    }

    fn take(&self, bytes: usize) -> bool {
        self.held
            .try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                held.checked_add(bytes).filter(|next| *next <= self.limit)
            })
            .is_ok()
    }

    fn give(&self, bytes: usize) {
        let _ = self.held.try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
            Some(held.saturating_sub(bytes))
        });
    }
}

/// The body of one inbound frame of a known length, grown and charged step by step.
pub(crate) struct FrameBody<'a> {
    body: Vec<u8>,
    len: usize,
    charged: usize,
    budget: Option<&'a Budget>,
}

impl FrameBody<'static> {
    pub(crate) fn new(len: usize) -> Self {
        Self::charged_to(len, BUDGET.get())
    }
}

impl<'a> FrameBody<'a> {
    fn charged_to(len: usize, budget: Option<&'a Budget>) -> Self {
        Self { body: Vec::new(), len, charged: 0, budget }
    }

    /// The next region to fill completely, or `None` once the body is whole.
    ///
    /// # Errors
    /// Returns an error when the budget cannot hold the next step.
    pub(crate) fn next_chunk(&mut self) -> Result<Option<&mut [u8]>, TransportError> {
        let filled = self.body.len();
        if filled >= self.len {
            return Ok(None);
        }
        let target = self.len.min(filled.saturating_mul(2).max(FIRST_STEP_BYTES));
        let step = target.saturating_sub(filled);
        if let Some(budget) = self.budget {
            if !budget.take(step) {
                (budget.on_refusal)();
                return Err(TransportError::Io(std::io::Error::new(
                    std::io::ErrorKind::OutOfMemory,
                    "gateway inbound frame budget exhausted",
                )));
            }
            self.charged = self.charged.saturating_add(step);
        }
        self.body.resize(target, 0);
        Ok(self.body.get_mut(filled..))
    }

    /// The complete body; its charge is returned.
    pub(crate) fn finish(mut self) -> Vec<u8> {
        std::mem::take(&mut self.body)
    }
}

impl Drop for FrameBody<'_> {
    fn drop(&mut self) {
        if let Some(budget) = self.budget {
            budget.give(self.charged);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_frames_are_charged_as_they_grow_and_released_when_dropped() {
        let budget = Budget::new(3 * FIRST_STEP_BYTES);
        let mut first = FrameBody::charged_to(1024 * 1024, Some(&budget));
        assert_eq!(
            first.next_chunk().expect("test: first step").map(|chunk| chunk.len()),
            Some(FIRST_STEP_BYTES),
            "the first step is fixed, not the declared length"
        );
        assert_eq!(
            first.next_chunk().expect("test: second step").map(|chunk| chunk.len()),
            Some(FIRST_STEP_BYTES),
            "the second step doubles the held body"
        );
        let mut second = FrameBody::charged_to(1024 * 1024, Some(&budget));
        assert!(second.next_chunk().expect("test: fits").is_some());
        assert!(
            second.next_chunk().is_err(),
            "a step past the budget must fail the read instead of allocating"
        );
        drop(first);
        assert_eq!(
            budget.held.load(Ordering::Acquire),
            FIRST_STEP_BYTES,
            "dropped frames return their charge"
        );
        drop(second);
        let mut small = FrameBody::charged_to(10, Some(&budget));
        assert_eq!(small.next_chunk().expect("test: small").map(|chunk| chunk.len()), Some(10));
        assert!(
            small.next_chunk().expect("test: whole").is_none(),
            "a whole body has no next step"
        );
        assert_eq!(small.finish().len(), 10);
        assert_eq!(budget.held.load(Ordering::Acquire), 0, "a finished frame returns its charge");
    }
}
