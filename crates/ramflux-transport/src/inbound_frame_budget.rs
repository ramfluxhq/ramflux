// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Byte budget for partly read frames from public gateway clients. Only body bytes that have
//! arrived are charged, and the body grows by exactly those bytes (QUIC chunks as received,
//! byte streams in steps of at most 4 KiB), so the charge always equals
//! the allocation and holding budget costs real upload. Each source key may hold at most its
//! share. A read whose next bytes do not fit fails, and the caller closes the stream or
//! connection; the charge is returned when the frame completes or its read is dropped. Only the
//! public ingress read sites take a charge: mesh and client reads are never charged.
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::TransportError;

/// Largest byte-stream read step; each step is charged and appended exactly. QUIC reads take
/// the received chunks directly.
const READ_STEP_BYTES: usize = 4 * 1024;

/// Gateway-wide budget for partly read public inbound frames, with a per-source share.
pub struct InboundFrameBudget {
    limit: usize,
    per_source: usize,
    held: Mutex<Held>,
    on_refusal: fn(),
}

#[derive(Default)]
struct Held {
    total: usize,
    // An entry exists only while its source holds bytes.
    sources: HashMap<Arc<str>, usize>,
}

impl InboundFrameBudget {
    /// `on_refusal` runs once for every frame read the budget fails.
    ///
    /// # Errors
    /// Returns an error when the per-source share is below the largest single frame or above
    /// the total.
    pub fn new(
        limit: usize,
        per_source: usize,
        on_refusal: fn(),
    ) -> Result<Arc<Self>, TransportError> {
        let largest =
            crate::MAX_GATEWAY_FRAME_BYTES.max(ramflux_protocol::custody::MAX_CUSTODY_FRAME_BYTES);
        if per_source < largest || per_source > limit {
            return Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "inbound frame budget requires {largest} <= per-source share {per_source} <= total {limit}"
                ),
            )));
        }
        Ok(Arc::new(Self { limit, per_source, held: Mutex::default(), on_refusal }))
    }

    fn take(&self, source: &Arc<str>, bytes: usize) -> bool {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let from_source = held.sources.get(source).copied().unwrap_or(0);
        let (Some(total), Some(next)) =
            (held.total.checked_add(bytes), from_source.checked_add(bytes))
        else {
            return false;
        };
        if total > self.limit || next > self.per_source {
            return false;
        }
        held.total = total;
        held.sources.insert(Arc::clone(source), next);
        true
    }

    fn give(&self, source: &Arc<str>, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.total = held.total.saturating_sub(bytes);
        let remaining = match held.sources.get_mut(source) {
            Some(from_source) => {
                *from_source = from_source.saturating_sub(bytes);
                *from_source
            }
            None => return,
        };
        if remaining == 0 {
            held.sources.remove(source);
        }
    }
}

/// The budget and source key that one public connection charges its frame reads to.
#[derive(Clone)]
pub struct IngressCharge {
    budget: Arc<InboundFrameBudget>,
    source: Arc<str>,
}

impl IngressCharge {
    #[must_use]
    pub fn new(budget: Arc<InboundFrameBudget>, source: &str) -> Self {
        Self { budget, source: Arc::from(source) }
    }
}

/// The body of one inbound frame of a known length, charged as its bytes arrive.
struct FrameBody<'a> {
    body: Vec<u8>,
    len: usize,
    charged: usize,
    charge: &'a IngressCharge,
}

impl<'a> FrameBody<'a> {
    fn new(len: usize, charge: &'a IngressCharge) -> Self {
        Self { body: Vec::new(), len, charged: 0, charge }
    }

    fn missing(&self) -> usize {
        self.len.saturating_sub(self.body.len())
    }

    /// Charges and appends exactly `bytes`.
    fn append(&mut self, bytes: &[u8]) -> Result<(), TransportError> {
        if !self.charge.budget.take(&self.charge.source, bytes.len()) {
            (self.charge.budget.on_refusal)();
            return Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::OutOfMemory,
                "gateway inbound frame budget exhausted",
            )));
        }
        self.charged = self.charged.saturating_add(bytes.len());
        self.body.reserve_exact(bytes.len());
        self.body.extend_from_slice(bytes);
        Ok(())
    }

    fn finish(mut self) -> Vec<u8> {
        std::mem::take(&mut self.body)
    }
}

impl Drop for FrameBody<'_> {
    fn drop(&mut self) {
        self.charge.budget.give(&self.charge.source, self.charged);
    }
}

fn ended_early(len: usize) -> TransportError {
    TransportError::Io(std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        format!("gateway frame ended before {len} bytes"),
    ))
}

/// Reads one length-prefixed frame of at most `limit` bytes from a public QUIC stream.
///
/// # Errors
/// Returns an error for an oversized or truncated frame, a stream error, or a full budget.
pub async fn read_ingress_quic_frame(
    recv: &mut quinn::RecvStream,
    limit: usize,
    charge: &IngressCharge,
) -> Result<Vec<u8>, TransportError> {
    let mut prefix = [0_u8; 4];
    recv.read_exact(&mut prefix).await.map_err(|error| match error {
        quinn::ReadExactError::ReadError(error) => crate::quic_errors::read(&error),
        quinn::ReadExactError::FinishedEarly(_) => ended_early(prefix.len()),
    })?;
    let len = u32::from_be_bytes(prefix) as usize;
    if len > limit {
        return Err(TransportError::FrameTooLarge { len });
    }
    let mut body = FrameBody::new(len, charge);
    while body.missing() > 0 {
        let chunk = recv
            .read_chunk(body.missing(), true)
            .await
            .map_err(|error| crate::quic_errors::read(&error))?
            .ok_or_else(|| ended_early(len))?;
        body.append(&chunk.bytes)?;
    }
    Ok(body.finish())
}

/// Reads one length-prefixed frame of at most `limit` bytes from a public byte stream
/// (TCP-TLS, or a custody stream on either carrier).
///
/// # Errors
/// Returns an error for an oversized or truncated frame, an I/O error, or a full budget.
pub async fn read_ingress_stream_frame<R: AsyncRead + Unpin + ?Sized>(
    recv: &mut R,
    limit: usize,
    charge: &IngressCharge,
) -> Result<Vec<u8>, TransportError> {
    let mut prefix = [0_u8; 4];
    recv.read_exact(&mut prefix).await?;
    let len = u32::from_be_bytes(prefix) as usize;
    if len > limit {
        return Err(TransportError::FrameTooLarge { len });
    }
    let mut body = FrameBody::new(len, charge);
    let mut step = [0_u8; READ_STEP_BYTES];
    while body.missing() > 0 {
        let want = body.missing().min(READ_STEP_BYTES);
        let buffer = step.get_mut(..want).ok_or_else(|| ended_early(len))?;
        let count = recv.read(buffer).await?;
        if count == 0 {
            return Err(ended_early(len));
        }
        body.append(step.get(..count).ok_or_else(|| ended_early(len))?)?;
    }
    Ok(body.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: usize = 1024 * 1024;

    #[test]
    fn only_received_bytes_are_charged_within_the_source_share() {
        let budget = InboundFrameBudget::new(12 * MIB, 5 * MIB, || {}).expect("test: valid budget");
        let a = IngressCharge::new(Arc::clone(&budget), "a");
        let b = IngressCharge::new(Arc::clone(&budget), "b");
        let mut empty = FrameBody::new(MIB, &a);
        assert_eq!(
            budget.held.lock().expect("test: lock").total,
            0,
            "a header alone holds nothing"
        );
        empty.append(&[0; 10]).expect("test: ten bytes fit");
        assert_eq!(empty.body.capacity(), 10, "the allocation equals the charge");
        let mut big = FrameBody::new(5 * MIB, &a);
        big.append(&vec![0; 5 * MIB - 10]).expect("test: rest of the share");
        assert!(big.append(&[0]).is_err(), "a source past its share must fail the read");
        let mut other = FrameBody::new(MIB, &b);
        other.append(&[0; 64]).expect("test: another source still reads while a holds its share");
        drop((empty, big));
        assert_eq!(
            budget.held.lock().expect("test: lock").total,
            64,
            "dropped frames return their charge"
        );
        assert_eq!(other.finish().len(), 64);
        let held = budget.held.lock().expect("test: lock");
        assert_eq!((held.total, held.sources.len()), (0, 0), "every charge must be returned");
        drop(held);
        assert!(
            InboundFrameBudget::new(32 * MIB, MIB, || {}).is_err(),
            "share below the largest frame"
        );
        assert!(InboundFrameBudget::new(5 * MIB, 6 * MIB, || {}).is_err(), "share above the total");
    }
}
