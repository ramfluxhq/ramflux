// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Opt-in public record commitment prefixes; never record contents or credentials.

use ramflux_protocol::custody::{DeviceSet, Envelope, object_hash};
use std::{fmt::Write as _, path::Path};

fn enabled() -> bool {
    std::env::var_os("RAMFLUX_CUSTODY_RECORD_TRACE").is_some_and(|value| value == "1")
        && tracing::enabled!(tracing::Level::DEBUG)
}

fn prefix(hash: &str) -> Option<String> {
    let bytes = ramflux_protocol::decode_base64url(hash).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut prefix = String::with_capacity(8);
    for byte in bytes.iter().take(4) {
        write!(&mut prefix, "{byte:02x}").ok()?;
    }
    Some(prefix)
}

fn record_prefix(record: &Envelope<DeviceSet>) -> Option<String> {
    prefix(&object_hash(record).ok()?)
}

pub(crate) fn write<T, E>(
    writer: &'static str,
    root: &Path,
    account: &str,
    record: &Envelope<DeviceSet>,
    write: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    if !enabled() {
        return write();
    }
    let old =
        super::read_stored(root, account).ok().and_then(|stored| record_prefix(&stored.record));
    let new = record_prefix(record);
    let emit = |phase: &'static str| {
        tracing::debug!(
            phase,
            writer,
            old_prefix = old.as_deref().unwrap_or("unavailable"),
            new_prefix = new.as_deref().unwrap_or("unavailable"),
            "custody record writer"
        );
    };
    emit("begin");
    let result = write();
    emit(if result.is_ok() { "complete" } else { "failed" });
    result
}

pub(crate) fn issue(hash: &str, source: &'static str) {
    if enabled() {
        tracing::debug!(
            source,
            base_prefix = prefix(hash).as_deref().unwrap_or("unavailable"),
            "custody pairing issue base"
        );
    }
}

pub(crate) fn prepare(record: &Envelope<DeviceSet>, expected: &str) {
    if enabled() {
        tracing::debug!(
            stored_prefix = record_prefix(record).as_deref().unwrap_or("unavailable"),
            transcript_prefix = prefix(expected).as_deref().unwrap_or("unavailable"),
            "custody pairing prepare records"
        );
    }
}
