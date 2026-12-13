// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Signed outer signal for whether a durable envelope may mint a wake.
//!
//! Absence means the send is visible. [`NONE`] opts out of a message wake.
//! [`CLEAR`] asks for a content-free clear wake. A call grant still mints `call_wake`.

use serde_json::Value;

/// Extension key. The value is [`NONE`], [`CLEAR`], or the key is absent.
pub const KEY: &str = "wake_eligibility";

/// The sender says this envelope is not a user-visible alert.
pub const NONE: &str = "none";

/// Same-root read cursor. The gateway mints a clear wake, not a message wake.
pub const CLEAR: &str = "clear";

/// True when the signed envelope opts out of a message wake.
#[must_use]
pub fn suppressed(ext: &crate::Ext) -> bool {
    ext.ext.get(KEY).and_then(Value::as_str) == Some(NONE)
}

/// True when the signed envelope asks for a clear wake.
#[must_use]
pub fn clears(ext: &crate::Ext) -> bool {
    ext.ext.get(KEY).and_then(Value::as_str) == Some(CLEAR)
}

/// Record the opt-out. The caller signs the envelope after this insert.
pub fn mark_silent(ext: &mut crate::Ext) {
    ext.ext.insert(KEY.to_owned(), Value::String(NONE.to_owned()));
}

/// Record a clear wake. The caller signs the envelope after this insert.
pub fn mark_clear(ext: &mut crate::Ext) {
    ext.ext.insert(KEY.to_owned(), Value::String(CLEAR.to_owned()));
}
