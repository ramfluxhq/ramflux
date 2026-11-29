// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Bounded, directory-relative removal of unreferenced bridge objects before connection.

use crate::{Error, Result};
use rustix::fs::{AtFlags, Dir};
use std::{
    collections::BTreeSet,
    fs::File,
    time::{Duration, Instant},
};

const SWEEP_BUDGET: Duration = Duration::from_secs(5);

pub(super) fn sweep(directory: &File, retained: &BTreeSet<&str>) -> Result<()> {
    let began = Instant::now();
    let entries = Dir::read_from(directory).map_err(|_| Error::BridgeObjectCleanup)?;
    for entry in entries {
        if began.elapsed() >= SWEEP_BUDGET {
            return Err(Error::BridgeObjectCleanup);
        }
        let entry = entry.map_err(|_| Error::BridgeObjectCleanup)?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..")
            || name.to_str().ok().is_some_and(|name| retained.contains(name))
        {
            continue;
        }
        // Never follow links or recurse into a substituted directory.
        match rustix::fs::unlinkat(directory, name, AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(_) => return Err(Error::BridgeObjectCleanup),
        }
    }
    directory.sync_all().map_err(|_| Error::BridgeObjectCleanup)
}
