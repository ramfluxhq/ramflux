// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Sign-out markers on Windows. The held handles do not share deletion, so neither
//! directory can be renamed or replaced by a link while a marker is being handled.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_READ, FILE_SHARE_WRITE,
};

use crate::platform::fs;

/// The marker directory, pinned together with its parent.
pub(super) struct MarkerDir {
    path: PathBuf,
    _pinned: [File; 2],
}

impl MarkerDir {
    /// `None` when the directory is absent and `create` is false.
    pub(super) fn open(root: &Path, create: bool) -> io::Result<Option<Self>> {
        let parent = pin(root)?;
        let path = root.join(super::DIRECTORY);
        let dir = match pin(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if !create {
                    return Ok(None);
                }
                // A concurrent sign-out may have created it first; the pin decides.
                let created = fs::create_owner_only_dir(&path).map_err(io::Error::other);
                let dir = pin(&path).map_err(|error| created.err().unwrap_or(error))?;
                fs::sync_path(root)?;
                dir
            }
            other => other?,
        };
        Ok(Some(Self { path, _pinned: [parent, dir] }))
    }

    pub(super) fn create(&self, account: &str) -> io::Result<()> {
        fs::open_owner_only_no_follow(&self.path.join(account))?.sync_all()?;
        fs::sync_path(&self.path)
    }

    pub(super) fn contains(&self, account: &str) -> io::Result<bool> {
        match fs::open_read_only_no_follow(&self.path.join(account)) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(super) fn remove(&self, account: &str) -> io::Result<()> {
        match std::fs::remove_file(self.path.join(account)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => fs::sync_path(&self.path),
        }
    }
}

fn pin(path: &Path) -> io::Result<File> {
    let dir = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = dir.metadata()?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a plain directory"));
    }
    Ok(dir)
}
