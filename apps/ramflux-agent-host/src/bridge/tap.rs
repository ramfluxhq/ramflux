// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Explicitly enabled recordings of test accounts; absent from production builds.
use crate::{Error, Result};
use serde_json::{Value, json};
use std::{
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    sync::{Mutex, OnceLock},
};

const MAX_RECORDING: u64 = 64 * 1024 * 1024;
struct Recording {
    file: std::fs::File,
    bytes: u64,
}
static RECORDING: OnceLock<Mutex<Option<Recording>>> = OnceLock::new();
fn open() -> Option<Recording> {
    if std::env::var("RAMFLUX_BRIDGE_TEST_ACCOUNT").as_deref() != Ok("1") {
        return None;
    }
    let path = std::path::PathBuf::from(std::env::var_os("RAMFLUX_BRIDGE_FRAME_TAP")?);
    let parent = path.parent()?;
    if std::fs::symlink_metadata(parent).ok()?.permissions().mode() & 0o077 != 0 {
        return None;
    }
    let file =
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).ok()?;
    Some(Recording { file, bytes: 0 })
}
pub(super) fn record(direction: &str, frame: &Value) -> Result<()> {
    let mut recording =
        RECORDING.get_or_init(|| Mutex::new(open())).lock().map_err(|_| Error::Storage)?;
    let Some(recording) = recording.as_mut() else {
        return Ok(());
    };
    let bytes = serde_json::to_vec(&json!({"timestamp_ms":crate::bus::now_ms(),"direction":direction,"frame":redact(frame.clone())})).map_err(|_| Error::State)?;
    let count =
        u64::try_from(bytes.len()).map_err(|_| Error::Limit)?.checked_add(1).ok_or(Error::Limit)?;
    recording.bytes = recording
        .bytes
        .checked_add(count)
        .filter(|size| *size <= MAX_RECORDING)
        .ok_or(Error::Limit)?;
    recording
        .file
        .write_all(&bytes)
        .and_then(|()| recording.file.write_all(b"\n"))
        .and_then(|()| recording.file.flush())
        .map_err(|_| Error::Storage)
}
fn redact(mut value: Value) -> Value {
    match &mut value {
        Value::Object(fields) => {
            for (key, field) in fields {
                let name = key.to_ascii_lowercase();
                if name.contains("token")
                    || name.contains("secret")
                    || name.contains("password")
                    || name.contains("passphrase")
                    || name.ends_with("_key") && name != "idempotency_key"
                {
                    *field = json!("[redacted]");
                } else {
                    *field = redact(std::mem::take(field));
                }
            }
        }
        Value::Array(fields) => {
            for field in fields {
                *field = redact(std::mem::take(field));
            }
        }
        _ => {}
    }
    value
}
