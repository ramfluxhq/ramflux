// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Export of a verified download to a caller-chosen path. Only whole, verified plaintext is
//! copied, and only after the worker has marked the import ready. The copy goes to an exclusive
//! temporary file in the destination directory, is fsynced, and is published with an exclusive
//! rename, which refuses to replace an existing name. The temporary name is removed on every path.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};

use super::codes::{CODE_ALREADY_EXISTS, CODE_PATH_REFUSED, CODE_SEAL_FAILED, Refusal};
use crate::SdkError;

const COPY_CHUNK_BYTES: usize = 64 * 1024;

/// Copies exactly `length` bytes of `source` to `dest`, refusing when `dest` already exists.
/// # Errors
/// Returns `already_exists` for an existing destination, `path_refused` for an invalid path or
/// refused rename, and `seal_failed` when the copy or directory sync fails.
pub(crate) fn publish(
    source: &Path,
    length: u64,
    dest: &Path,
    authorize: &dyn Fn() -> Result<(), SdkError>,
) -> Result<(), SdkError> {
    let parent = destination_parent(dest)?;
    let name = dest.file_name().ok_or(Refusal::new(CODE_PATH_REFUSED))?;
    if fs::symlink_metadata(dest).is_ok() {
        return Err(Refusal::new(CODE_ALREADY_EXISTS).into());
    }
    let temp = parent.join(format!(".{}.rf-export-{}.tmp", name.to_string_lossy(), nonce()?));
    let result = copy_exact(source, &temp, length, authorize).and_then(|()| {
        authorize()?;
        crate::platform::fs::rename_no_replace(&temp, dest).map_err(|error| {
            Refusal::new(if error.kind() == ErrorKind::AlreadyExists {
                CODE_ALREADY_EXISTS
            } else {
                CODE_PATH_REFUSED
            })
            .into()
        })
    });
    let _ = fs::remove_file(&temp);
    result?;
    crate::platform::fs::sync_path(&parent).map_err(|_| Refusal::new(CODE_SEAL_FAILED).into())
}

/// The destination's directory: absolute, free of `..` and `.` components, and every ancestor a
/// real directory (not a symlink) that exists.
fn destination_parent(dest: &Path) -> Result<PathBuf, Refusal> {
    if !dest.is_absolute()
        || dest.components().any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    {
        return Err(Refusal::new(CODE_PATH_REFUSED));
    }
    let parent = dest.parent().ok_or(Refusal::new(CODE_PATH_REFUSED))?;
    // Every ancestor must be a real directory, not only the last one: a symlinked ancestor would
    // redirect the publish outside the directory the caller named.
    for ancestor in parent.ancestors().filter(|path| !path.as_os_str().is_empty()) {
        let meta = fs::symlink_metadata(ancestor).map_err(|_| Refusal::new(CODE_PATH_REFUSED))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(Refusal::new(CODE_PATH_REFUSED));
        }
    }
    Ok(parent.to_path_buf())
}

/// An exclusive, fsynced copy of exactly `length` bytes.
fn copy_exact(
    source: &Path,
    temp: &Path,
    length: u64,
    authorize: &dyn Fn() -> Result<(), SdkError>,
) -> Result<(), SdkError> {
    let mut input = File::open(source).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temp)
        .map_err(|_| Refusal::new(CODE_PATH_REFUSED))?;
    let mut left = length;
    let mut buffer = vec![0_u8; COPY_CHUNK_BYTES];
    while left > 0 {
        authorize()?;
        let count = (&mut input)
            .take(left)
            .read(&mut buffer)
            .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        if count == 0 {
            return Err(Refusal::new(CODE_SEAL_FAILED).into());
        }
        let bytes = buffer.get(..count).ok_or(Refusal::new(CODE_SEAL_FAILED))?;
        output.write_all(bytes).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        left =
            left.saturating_sub(u64::try_from(count).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?);
    }
    output.sync_all().map_err(|_| Refusal::new(CODE_SEAL_FAILED).into())
}

fn nonce() -> Result<String, Refusal> {
    let mut bytes = [0_u8; 8];
    getrandom::fill(&mut bytes).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    Ok(bytes.iter().fold(String::with_capacity(16), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    }))
}
