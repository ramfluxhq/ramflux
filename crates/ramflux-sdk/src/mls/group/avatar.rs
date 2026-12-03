// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Member-only image reads and locally authorized encrypted settings mutations.

use super::{
    GroupEngine, Parts, admin, commit,
    host::{b64, fail},
    join, settings,
};
use crate::SdkError;
use serde_json::{Value, json};
use std::io::Write as _;

pub(crate) fn size_error() -> SdkError {
    fail("avatar_too_large", "group avatar exceeds 40960 bytes")
}

impl GroupEngine<'_> {
    pub(super) async fn initialize_settings(
        &self,
        id: &[u8; 32],
        now_ms: u64,
    ) -> Result<(), SdkError> {
        let store = self.store_handle()?;
        let group = commit::load_group(&store, id)?;
        let parts =
            Parts { mls: self.runtime.mls(), store: &store, root: join::data_root(self.client)? };
        admin::set_named(&parts, id, Some(&group.name), Some(group.approval), now_ms).await?;
        let events = self.apply(id, now_ms).await?;
        self.events.borrow_mut().extend(events);
        Ok(())
    }

    pub(crate) async fn avatar_change_json(
        &self,
        id: &[u8; 32],
        prepare: Option<&str>,
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        // Refuse ordinary members before refresh, prepare access, or any network submission.
        let store = self.store_handle()?;
        let group = commit::load_group(&store, id)?;
        super::ownership::require_active(&group)?;
        admin::require_admin(&group)?;
        let avatar = if let Some(prepare) = prepare {
            let bytes = crate::attachment_send::avatar_prepare(self.client, prepare, id, now_ms)?;
            let image = crate::bus::sanitize_avatar(&bytes)?;
            if image.png.len() > settings::IMAGE_MAX {
                return Err(size_error());
            }
            json!({"png":b64(&image.png),"avatar_id":b64(blake3::hash(&image.png).as_bytes()),"updated_at":now_ms})
        } else {
            Value::Null
        };
        self.require_current(id, now_ms).await?;
        let mut group = commit::load_group(&store, id)?;
        admin::require_admin(&group)?;
        let body = settings::document(&store, &group, None, None, Some(avatar))?;
        let parts =
            Parts { mls: self.runtime.mls(), store: &store, root: join::data_root(self.client)? };
        let seq = admin::admin_state(&parts, &mut group, &body, now_ms).await?;
        group.log_seq = group.log_seq.max(seq);
        store.put_group_merged(parts.mls, &group)?;
        let events = self.apply(id, now_ms).await?;
        self.events.borrow_mut().extend(events);
        Ok(json!({"state":"applied","log_seq":seq,"avatar":settings::avatar_view(&store,id)?}))
    }

    pub(crate) fn avatar_get_json(&self, id: &[u8; 32]) -> Result<Value, SdkError> {
        self.media_group_gate(id)?;
        let store = self.store_handle()?;
        let row: Option<Value> = store.read("rf/lg/settings", id)?;
        let avatar = row.as_ref().and_then(|v| v.get("avatar")).unwrap_or(&Value::Null);
        let Some(bytes) = settings::image_bytes(avatar)? else {
            return Ok(json!({"avatar":null,"path":null}));
        };
        let path = settings::cache_file(&join::data_root(self.client)?, store.session_owner()?, id);
        let dir = path.parent().ok_or_else(|| fail("storage", "avatar cache directory"))?;
        std::fs::create_dir_all(dir).map_err(|e| fail("storage", e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| fail("storage", e.to_string()))?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        options
            .open(&path)
            .and_then(|mut file| file.write_all(&bytes))
            .map_err(|e| fail("storage", e.to_string()))?;
        Ok(
            json!({"avatar":settings::avatar_view(&store,id)?,"path":path.to_str().ok_or_else(|| fail("storage","avatar path"))?}),
        )
    }
}
