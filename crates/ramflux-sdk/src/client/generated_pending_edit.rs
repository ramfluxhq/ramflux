// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Greatest-pair early Edit retention, charged to the authenticated source's raw quota.
use crate::client::identity_authority::HeadUse;
use crate::{GatewayInboxEntry, RamfluxClient, SdkError};
use ramflux_protocol::message as g;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct Pending {
    revision: u64,
    event_id: Vec<u8>,
    copy_id: String,
    committed_key: String,
    #[serde(default)]
    own_sent: bool,
}
fn key(target: &str, root: &str) -> String {
    format!("routed/pending-edit/{target}/{root}")
}
impl RamfluxClient {
    pub(crate) fn scrub_notepad_pending_edits(
        &self,
        conversation: &str,
        cutoff_hlc: Option<u64>,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        for k in db.actor_state_keys("routed/pending-edit/")? {
            let Some(pending) = db.load_actor_state::<Pending>(&k)? else {
                continue;
            };
            let should_scrub = match db.raw_inner_copy(&pending.copy_id)? {
                Some(raw) => match Self::decode_generated_inner(&raw.bytes) {
                    Ok((identity, _)) => {
                        identity.conversation_id == conversation
                            && cutoff_hlc.is_none_or(|cutoff| identity.hlc <= cutoff)
                    }
                    Err(_) => false,
                },
                None => false,
            };
            if should_scrub {
                db.finish_raw_inner_reparse(&pending.copy_id)?;
                db.remove_actor_state(&k)?;
            }
        }
        Ok(())
    }

    pub(crate) fn park_generated_edit(
        &self,
        entry: &GatewayInboxEntry,
        identity: &g::EventIdentity,
        edit: &g::Edit,
        bytes: &[u8],
        own_sent: bool,
    ) -> Result<(), SdkError> {
        let target = edit
            .target
            .as_ref()
            .ok_or_else(|| SdkError::InboundRejected("edit target missing".into()))?;
        let target_id = ramflux_protocol::encode_base64url(&target.id);
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        if target.author_anchor != source.root_commitment() {
            return Err(SdkError::InboundRejected(
                "early Edit author claim differs from source".into(),
            ));
        }
        let db = self.account_db()?;
        let key = key(&target_id, source.root_commitment());
        if let Some(old) = db.load_actor_state::<Pending>(&key)? {
            if (edit.revision, identity.id.as_slice()) <= (old.revision, old.event_id.as_slice()) {
                return Ok(());
            }
            db.finish_raw_inner_reparse(&old.copy_id)?;
        }
        let pending = Pending {
            revision: edit.revision,
            event_id: identity.id.clone(),
            copy_id: format!(
                "early-edit/{target_id}/{}",
                ramflux_protocol::encode_base64url(&identity.id)
            ),
            committed_key: self.authenticated_committed_key(HeadUse::NewAuthorization, entry)?,
            own_sent,
        };
        db.put_unsupported_raw_copy(ramflux_storage::RawInnerCopyWrite {
            owner_id: &ramflux_protocol::encode_base64url(&identity.id),
            verified_source_anchor: source.root_commitment(),
            copy_id: &pending.copy_id,
            kind: ramflux_storage::RawInnerCopyKind::OuterInner,
            bytes,
            bounded_metadata: &serde_json::to_vec(&pending)?,
        })?;
        db.bind_raw_inner_copy(&pending.copy_id, &target_id)?;
        db.persist_message_actor_state(&target_id, &key, &pending)?;
        Ok(())
    }

    pub(crate) fn resolve_generated_pending_edit(
        &self,
        conversation: &str,
        target_id: &str,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        let Some(original) = db.load_actor_state::<g::EventIdentity>(&format!(
            "routed/generated-identity/{target_id}"
        ))?
        else {
            return Ok(());
        };
        let Some(author) = original.author.as_ref() else {
            return Ok(());
        };
        // A known header/placeholder does not mean Message content is available.
        // Keep the parked edit until its target can actually be edited.
        if db.message_content(target_id)?.is_none() {
            return Ok(());
        }
        let key = key(target_id, &author.account_anchor);
        // A foreign root can name a predictable target id before the target exists,
        // but its register cannot replace the original author's greatest-pair Edit.
        for (other, pending) in
            db.message_actor_entries::<Pending>(target_id, "routed/pending-edit/")?
        {
            if other != key {
                db.finish_raw_inner_reparse(&pending.copy_id)?;
                db.remove_actor_state(&other)?;
            }
        }
        let Some(pending) = db.load_actor_state::<Pending>(&key)? else {
            return Ok(());
        };
        let Some(raw) = db.raw_inner_copy(&pending.copy_id)? else {
            db.remove_actor_state(&key)?;
            return Ok(());
        };
        let Some(committed) =
            db.load_actor_state::<crate::client::routed::Committed>(&pending.committed_key)?
        else {
            return Ok(());
        };
        let applied = if pending.own_sent {
            (|| {
                let source = self
                    .authenticated_device_identity(HeadUse::NewAuthorization, &committed.entry)?;
                self.apply_generated_edit_authorized(
                    super::message_mutations::EditContext {
                        entry: &committed.entry,
                        source: &source,
                        imported: None,
                        own_sent: true,
                        author_submit: false,
                    },
                    conversation,
                    &raw.bytes,
                    None,
                )
            })()
        } else {
            self.apply_generated_edit_entry(&committed.entry, conversation, &raw.bytes)
        };
        match applied {
            Ok(_) | Err(SdkError::InboundRejected(_) | SdkError::GeneratedRefused { .. }) => {
                db.finish_raw_inner_reparse(&pending.copy_id)?;
                db.remove_actor_state(&key)?;
            }
            Err(SdkError::InboundPending(_) | SdkError::DirectoryAuthorityUnavailable { .. }) => (),
            Err(error) if crate::client::inbox_failure::deterministic(&error).is_some() => {
                // A now-revoked early sender must not poison the target's receive transaction.
                db.finish_raw_inner_reparse(&pending.copy_id)?;
                db.remove_actor_state(&key)?;
            }
            Err(error) => return Err(error),
        }
        Ok(())
    }
}

impl RamfluxClient {
    pub(crate) fn retire_pending_generated_edit_for_delete(
        &self,
        target: &g::MessageRef,
    ) -> Result<(), SdkError> {
        let owner = ramflux_protocol::encode_base64url(&target.id);
        let db = self.account_db()?;
        let pending_key = key(&owner, &target.author_anchor);
        let Some(pending) = db.load_actor_state::<Pending>(&pending_key)? else { return Ok(()) };
        let proof = format!(
            "routed/own-sent-attestation/{owner}/{}",
            ramflux_protocol::encode_base64url(&pending.event_id)
        );
        db.retire_message_copies(
            &owner,
            &[
                ("raw_inner".into(), pending.copy_id),
                ("raw_inner".into(), proof.clone()),
                ("actor".into(), proof),
                ("actor".into(), pending.committed_key.clone()),
                ("event".into(), format!("gateway/delivery/v2/{}", pending.committed_key)),
                ("actor".into(), pending_key),
            ],
        )?;
        Ok(())
    }
}
