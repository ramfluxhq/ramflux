// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Explicit recordings and crash points for test accounts; absent from production builds.
use crate::{Error, Result};
use serde_json::{Value, json};
use std::{
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    sync::{Mutex, OnceLock},
};

// Three maximum bridge frames plus recording metadata fit without disabling the disk quota.
const MAX_RECORDING: u64 = 256 * 1024 * 1024;
struct Recording {
    file: std::fs::File,
    bytes: u64,
}
static RECORDING: OnceLock<Mutex<Option<Recording>>> = OnceLock::new();
fn open() -> Result<Option<Recording>> {
    if std::env::var("RAMFLUX_BRIDGE_TEST_ACCOUNT").as_deref() != Ok("1") {
        return Ok(None);
    }
    let path = std::path::PathBuf::from(
        std::env::var_os("RAMFLUX_BRIDGE_FRAME_TAP").ok_or(Error::Config)?,
    );
    let parent = path.parent().ok_or(Error::Config)?;
    let metadata = std::fs::symlink_metadata(parent).map_err(|_| Error::Storage)?;
    if !metadata.is_dir()
        || metadata.mode() & 0o777 != 0o700
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(Error::Storage);
    }
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| Error::Storage)?;
    Ok(Some(Recording { file, bytes: 0 }))
}
pub(super) fn record(direction: &str, frame: &Value) -> Result<()> {
    let mut guard =
        RECORDING.get_or_init(|| Mutex::new(None)).lock().map_err(|_| Error::Storage)?;
    if guard.is_none() {
        *guard = open()?;
    }
    let Some(recording) = guard.as_mut() else { return Ok(()) };
    let timestamp = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|_| Error::State)?;
    let frame_bytes = serde_json::to_vec(frame).map_err(|_| Error::State)?.len();
    let bytes = serde_json::to_vec(&json!({"ts":timestamp,"t_ms":crate::bus::now_ms(),"conn":"host","kind":"frame","dir":if direction == "host_to_prx" { "out" } else { "in" },"frame":redact(frame.clone()),"bytes":frame_bytes})).map_err(|_| Error::State)?;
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
pub(super) fn crash(point: &str) {
    if std::env::var("RAMFLUX_BRIDGE_TEST_ACCOUNT").as_deref() == Ok("1")
        && std::env::var("RAMFLUX_BRIDGE_CRASH_AT").as_deref() == Ok(point)
    {
        std::process::exit(91);
    }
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
