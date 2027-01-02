// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Member-only image reads and locally authorized encrypted settings mutations.

use super::{
    GroupEngine, Parts, admin, commit,
    host::{b64, fail},
    join, settings,
};
use crate::SdkError;
use serde_json::{Value, json};

pub(crate) fn size_error() -> SdkError {
    fail("avatar_too_large", "group avatar exceeds 40960 bytes")
}

impl GroupEngine<'_> {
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
        let observed = settings::sequence(&store, id)?;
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
        settings::ensure_sequence(&store, id, observed)?;
        let mut group = commit::load_group(&store, id)?;
        admin::require_admin(&group)?;
        let body = settings::document(
            &store,
            &group,
            settings::SettingsMutation {
                name: None,
                description: None,
                approval: None,
                avatar: Some(avatar),
            },
        )?;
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
        let avatar_id = avatar
            .get("avatar_id")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("avatar_invalid_image", "invalid group avatar"))?;
        let root = join::data_root(self.client)?;
        let owner = store.session_owner()?;
        let path = settings::cache_file_versioned(&root, owner, id, avatar_id)?;
        super::avatar_cache::write(&path, &bytes)?;
        settings::prune_cache_except(
            &root,
            owner,
            id,
            path.file_name().and_then(|name| name.to_str()),
        );
        Ok(
            json!({"avatar":settings::avatar_view(&store,id)?,"path":path.to_str().ok_or_else(|| fail("storage","avatar path"))?}),
        )
    }
}
