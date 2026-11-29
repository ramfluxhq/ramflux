// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Per-account bridge socket file name and the platform path-length limit.
use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const NAME_HEX: usize = 16;

/// `sha256` of the UTF-8 account id, first 16 lowercase hex characters, plus `.sock`.
#[must_use]
pub(super) fn file_name(account: &str) -> String {
    format!("{}.sock", prefix(account))
}

/// Rejects a path that cannot fit in `sockaddr_un` (macOS 104, Linux 108), including the NUL.
/// A configured 64-hex account file is rewritten to the 16-hex name in the same directory.
///
/// # Errors
/// Returns [`Error::Config`] when the path is too long for this system.
pub(super) fn resolve(path: &Path, account: &str) -> Result<PathBuf> {
    let short = file_name(account);
    let long = format!("{}.sock", digest_hex(account));
    let file = path.file_name().and_then(|name| name.to_str()).unwrap_or("");
    let path = if file == long {
        eprintln!("agent bridge socket name is 16 hex, not 64; using {short}");
        path.with_file_name(short)
    } else {
        path.to_path_buf()
    };
    let bytes = path.as_os_str().as_bytes().len();
    let limit = if cfg!(target_os = "macos") { 104 } else { 108 };
    if bytes >= limit {
        eprintln!("agent bridge socket path is too long: {bytes} bytes, limit {limit}");
        return Err(Error::Config);
    }
    Ok(path)
}

fn prefix(account: &str) -> String {
    digest_hex(account).get(..NAME_HEX).unwrap_or("0000000000000000").to_owned()
}

fn digest_hex(account: &str) -> String {
    let digest = Sha256::digest(account.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}
