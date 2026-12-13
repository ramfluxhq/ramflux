// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Per-account object directory, anchored file opens and streamed digest admission.
use super::{hash, wire};
use crate::{Error, Result};
use rustix::fs::{self, Mode, OFlags};
use std::{
    fs::File,
    io::Write,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub(super) struct Objects {
    path: PathBuf,
    directory: File,
}
fn private(file: &File) -> Result<()> {
    let metadata = file.metadata().map_err(|_| Error::Storage)?;
    if !metadata.is_dir()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o777 != 0o700
    {
        return Err(Error::Storage);
    }
    Ok(())
}
fn child(parent: &File, name: &str) -> Result<File> {
    match fs::mkdirat(parent, name, Mode::RWXU) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(_) => return Err(Error::Storage),
    }
    let file = File::from(
        fs::openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Error::Storage)?,
    );
    private(&file)?;
    parent.sync_all().map_err(|_| Error::Storage)?;
    Ok(file)
}

/// Apply the launcher's object/workspace fence to standalone host startup.
/// # Errors
/// Refuses overlapping storage, an unavailable workspace or unsafe ancestors.
pub(crate) fn validate_location(state_path: &Path, account: &str, workspace: &Path) -> Result<()> {
    ramflux_sdk::prx_host::validate_bridge_object_workspace(state_path, account, workspace).map_err(
        |error| match error {
            ramflux_sdk::SdkError::LocalBusRefused { code, .. }
                if code == "host_workspace_overlap" =>
            {
                Error::BridgeWorkspaceOverlap
            }
            ramflux_sdk::SdkError::LocalBusRefused { code, .. }
                if code == "host_workspace_invalid" =>
            {
                Error::Config
            }
            _ => Error::BridgeObjectDirectory,
        },
    )
}

impl Objects {
    pub(super) fn create(state_path: &Path, account: &str) -> Result<Self> {
        let parent = state_path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = std::fs::canonicalize(parent).map_err(|_| Error::Storage)?;
        ramflux_sdk::prx_host::validate_directory_ancestors(&parent)
            .map_err(|_| Error::BridgeObjectDirectory)?;
        let root = File::from(
            fs::open(
                &parent,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| Error::Storage)?,
        );
        private(&root)?;
        let hash = hash::sha256_hex(account.as_bytes())?;
        let path = parent.join("bridge-objects").join(&hash);
        let text = path.to_str().ok_or(Error::Config)?;
        if wire::inert_text(text) != text {
            return Err(Error::Config);
        }
        let objects = child(&root, "bridge-objects")?;
        let directory = child(&objects, &hash)?;
        Ok(Self { path, directory })
    }
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
    pub(super) fn validate(&self) -> Result<()> {
        private(&self.directory)?;
        let path = std::fs::symlink_metadata(&self.path).map_err(|_| Error::Storage)?;
        let opened = self.directory.metadata().map_err(|_| Error::Storage)?;
        if !path.is_dir() || path.ino() != opened.ino() || path.dev() != opened.dev() {
            return Err(Error::Storage);
        }
        Ok(())
    }
    pub(super) fn copy_verified(
        &self,
        name: &str,
        size: u64,
        sha256: &str,
        writer: &mut impl Write,
    ) -> Result<()> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.len() > 255
            || name.chars().any(|ch| matches!(ch, '/' | '\\' | '\0'))
        {
            return Err(Error::EngineRejected);
        }
        self.validate()?;
        let mut file = File::from(
            fs::openat(
                &self.directory,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| Error::EngineRejected)?,
        );
        let metadata = file.metadata().map_err(|_| Error::Storage)?;
        if !metadata.is_file()
            || metadata.uid() != rustix::process::geteuid().as_raw()
            || metadata.len() != size
            || hash::copy_sha256(&mut file, writer, size)? != sha256
        {
            return Err(Error::EngineRejected);
        }
        Ok(())
    }
}
