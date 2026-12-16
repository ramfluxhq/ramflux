// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Pending verified home node selection for a newly staged/enrolled recipient account.

use crate::SdkError;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const MAX_RECORD_BYTES: usize = 4096;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PendingHomeNode {
    account_id: String,
    node_id: String,
}

fn pending_path(root: &Path, account_id: &str) -> PathBuf {
    let name = ramflux_protocol::hash_hex("ramflux.pairing.home_node", account_id.as_bytes());
    root.join("pairing-home-node").join(format!("{name}.json"))
}

pub(in crate::bus) fn save_pending_home_node(
    root: &Path,
    account_id: &str,
    node_id: &str,
) -> Result<(), SdkError> {
    if account_id.is_empty() || node_id.is_empty() {
        return Err(SdkError::PairingCode("InvalidInput"));
    }
    let record = PendingHomeNode { account_id: account_id.to_owned(), node_id: node_id.to_owned() };
    let bytes = serde_json::to_vec(&record)?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(SdkError::LocalBus("pending home node record exceeds size limit".into()));
    }
    let dir = root.join("pairing-home-node");
    std::fs::create_dir_all(&dir)?;
    crate::platform::fs::set_owner_only_dir(&dir)?;
    let path = pending_path(root, account_id);
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| SdkError::CustodyRandomUnavailable)?;
    let tmp = dir.join(format!(".pending-{}.tmp", ramflux_protocol::encode_base64url(nonce)));
    let result: Result<(), SdkError> = (|| {
        {
            let mut file = crate::platform::fs::open_owner_only_truncate(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        std::fs::rename(&tmp, &path)?;
        crate::platform::fs::sync_path(&dir)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

pub(in crate::bus) fn load_pending_home_node(
    root: &Path,
    account_id: &str,
) -> Result<Option<String>, SdkError> {
    let path = pending_path(root, account_id);
    let file = match crate::platform::fs::open_read_only_no_follow(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    let limit = u64::try_from(MAX_RECORD_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
    file.take(limit).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(SdkError::LocalBus("pending home node record exceeds size limit".into()));
    }
    let row: PendingHomeNode = serde_json::from_slice(&bytes)?;
    if row.account_id != account_id || row.node_id.is_empty() {
        return Ok(None);
    }
    Ok(Some(row.node_id))
}

pub(in crate::bus) fn clear_pending_home_node(root: &Path, account_id: &str) {
    let _ = std::fs::remove_file(pending_path(root, account_id));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_load_and_clear_pending_home_node_roundtrips() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = tempfile::tempdir()?;
        assert_eq!(load_pending_home_node(dir.path(), "acct-1")?, None);
        save_pending_home_node(dir.path(), "acct-1", "node.ramflux.org")?;
        assert_eq!(
            load_pending_home_node(dir.path(), "acct-1")?.as_deref(),
            Some("node.ramflux.org")
        );
        clear_pending_home_node(dir.path(), "acct-1");
        assert_eq!(load_pending_home_node(dir.path(), "acct-1")?, None);
        Ok(())
    }

    #[test]
    fn load_pending_home_node_ignores_mismatched_account_id()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = pending_path(dir.path(), "acct-b");
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec(&PendingHomeNode {
            account_id: "acct-a".into(),
            node_id: "node.ramflux.org".into(),
        })?;
        std::fs::write(&path, bytes)?;
        assert_eq!(load_pending_home_node(dir.path(), "acct-b")?, None);
        Ok(())
    }
}
