// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Root provenance, explicit provisional replacement, and stale-session retirement.
use crate::prelude::*;
use crate::{ContactReason, ContactRootChange, ContactRootSource};
use serde_json::{Value, json};

fn stored_fingerprint(identity: &Value) -> Option<String> {
    identity
        .get("node")
        .and_then(|node| node.get("key_fingerprint"))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_ascii_lowercase)
}

#[derive(Clone, Copy)]
struct VerifiedHomePinInput<'a> {
    principal: &'a str,
    home: &'a str,
    node_url: &'a str,
    key_fingerprint: &'a str,
    preserve_lookup_provenance: bool,
    sync_siblings: bool,
}

impl RamfluxClient {
    pub(crate) fn contact_own_commitment(&self) -> Result<String, SdkError> {
        self.own_account_anchor()
    }

    pub(crate) fn decorate_contact_identity(
        &self,
        old: &Value,
        identity: &mut Value,
        card: Option<&crate::ContactCardBody>,
        replaced: bool,
    ) -> Result<(), SdkError> {
        if let Some(card) = card {
            let unsigned_v4 = card.version == 3 && card.root_public_key.is_empty();
            let identity_verified = identity.get("kind_verified") == Some(&Value::Bool(true));
            if !unsigned_v4 && old["kind_verified"] != true {
                if !identity_verified {
                    for (field, value) in [
                        ("display_name", json!(card.display_name)),
                        ("kind_asserted", json!(card.kind_asserted)),
                    ] {
                        identity[field] =
                            old.get(field).filter(|v| !v.is_null()).cloned().unwrap_or(value);
                    }
                } else if let Some(existing) =
                    old.get("display_name").filter(|v| !v.is_null()).cloned()
                {
                    // Adopt marks the new custody profile verified before this runs. A label that
                    // existed before that adoption still wins; card assertions never overwrite it.
                    identity["display_name"] = existing;
                }
            }
            identity["node"] = json!(card.node);
        }
        let source = if replaced || old["contact_identity_commitment"].is_null() {
            if card.is_some() { ContactRootSource::Card } else { ContactRootSource::Lookup }
        } else {
            let old_source = self.contact_root_source(old)?;
            if card.is_some() && old_source == ContactRootSource::Lookup {
                ContactRootSource::Card
            } else {
                old_source
            }
        };
        identity["root_source"] = json!(source);
        Ok(())
    }

    /// Records lookup provenance for a root first learned from a root-verified network
    /// manifest rather than an imported card. Existing provenance is never rewritten.
    pub(crate) fn mark_lookup_root(&self, principal: &str) -> Result<(), SdkError> {
        let db = self.account_db()?;
        let Some(mut identity) = db.client_record("identity", principal)? else {
            return Ok(());
        };
        // The first-seen caller cannot carry a node. Keep this guard for future callers
        // so a legacy card pin cannot be relabeled as lookup.
        if identity.get("root_source").is_some_and(|v| !v.is_null())
            || identity.get("node").is_some_and(|v| !v.is_null())
        {
            return Ok(());
        }
        identity["root_source"] = json!(ContactRootSource::Lookup);
        db.persist_client_record("identity", principal, &identity)?;
        Ok(())
    }

    /// Pins the home node a contact card was verified against. Attachment grants name the
    /// grantee's home, so this is the only source of it; a different value later is a conflict,
    /// never an overwrite.
    /// # Errors
    /// Returns `RootConflict` when another home is already pinned for the contact.
    pub(crate) fn pin_contact_home(&self, principal: &str, home: &str) -> Result<(), SdkError> {
        let db = self.account_db()?;
        let Some(mut identity) = db.client_record("identity", principal)? else {
            return Err(ContactReason::UnknownPrincipal.into());
        };
        match identity.get("home_node_id").and_then(Value::as_str) {
            Some(existing) if existing == home => return Ok(()),
            Some(_) => return Err(ContactReason::RootConflict.into()),
            None => {}
        }
        identity["home_node_id"] = json!(home);
        db.persist_client_record("identity", principal, &identity)?;
        Ok(())
    }

    /// Pins the verified card home and its node-key fingerprint in one write.
    ///
    /// # Errors
    /// Returns `InvalidCard` when the fingerprint is not 64 hex digits or the
    /// node URL is empty, `UnknownPrincipal` when the contact is absent,
    /// `RootConflict` when a different home is already pinned, and
    /// `NodeFingerprintMismatch` when a different fingerprint is already stored.
    pub(crate) fn pin_verified_card_home(
        &self,
        principal: &str,
        home: &str,
        node_url: &str,
        key_fingerprint: &str,
    ) -> Result<(), SdkError> {
        self.pin_verified_home_inner(VerifiedHomePinInput {
            principal,
            home,
            node_url,
            key_fingerprint,
            preserve_lookup_provenance: false,
            sync_siblings: true,
        })
    }

    pub(crate) fn contact_has_node_fingerprint(&self, principal: &str) -> Result<bool, SdkError> {
        Ok(self
            .account_db()?
            .client_record("identity", principal)?
            .as_ref()
            .and_then(stored_fingerprint)
            .is_some())
    }

    /// Pins a verified home node and node-key fingerprint learned from a non-card source
    /// (such as `@username` lookup or attachment roster planning) while preserving existing lookup
    /// provenance.
    pub(crate) fn pin_verified_contact_home(
        &self,
        principal: &str,
        home: &str,
        node_url: &str,
        key_fingerprint: &str,
    ) -> Result<(), SdkError> {
        self.pin_verified_home_inner(VerifiedHomePinInput {
            principal,
            home,
            node_url,
            key_fingerprint,
            preserve_lookup_provenance: true,
            sync_siblings: true,
        })
    }

    pub(crate) fn pin_verified_contact_home_from_sibling(
        &self,
        principal: &str,
        home: &str,
        node_url: &str,
        key_fingerprint: &str,
    ) -> Result<(), SdkError> {
        self.pin_verified_home_inner(VerifiedHomePinInput {
            principal,
            home,
            node_url,
            key_fingerprint,
            preserve_lookup_provenance: true,
            sync_siblings: false,
        })
    }

    fn pin_verified_home_inner(&self, input: VerifiedHomePinInput<'_>) -> Result<(), SdkError> {
        let VerifiedHomePinInput {
            principal,
            home,
            node_url,
            key_fingerprint,
            preserve_lookup_provenance,
            sync_siblings,
        } = input;
        let fingerprint = crate::client::recipient_home::require_card_fingerprint(key_fingerprint)?;
        if node_url.is_empty() {
            return Err(ContactReason::InvalidCard.into());
        }
        let db = self.account_db()?;
        let Some(mut identity) = db.client_record("identity", principal)? else {
            return Err(ContactReason::UnknownPrincipal.into());
        };
        let commitment =
            identity.get("contact_identity_commitment").and_then(Value::as_str).map(str::to_owned);
        if let Some(ref root) = commitment
            && let Some((stored_home, stored_fp)) =
                crate::client::foreign_manifest::stored_source(self, root)?
        {
            if stored_home != home {
                return Err(ContactReason::RootConflict.into());
            }
            if stored_fp != fingerprint {
                return Err(ContactReason::NodeFingerprintMismatch.into());
            }
        }
        let mut changed = false;
        match identity.get("home_node_id").and_then(Value::as_str) {
            Some(existing) if existing == home => {}
            Some(_) => return Err(ContactReason::RootConflict.into()),
            None => {
                identity["home_node_id"] = json!(home);
                changed = true;
            }
        }
        match stored_fingerprint(&identity) {
            Some(existing) if existing != fingerprint => {
                return Err(ContactReason::NodeFingerprintMismatch.into());
            }
            Some(_) => {}
            None => {
                if preserve_lookup_provenance
                    && identity.get("root_source").is_none_or(Value::is_null)
                    && identity.get("node").is_none_or(Value::is_null)
                {
                    let source = self.contact_root_source(&identity)?;
                    identity["root_source"] = json!(source);
                }
                identity["node"] = json!({"url": node_url, "key_fingerprint": fingerprint});
                changed = true;
            }
        }
        db.persist_client_record("identity", principal, &identity)?;
        if let Some(ref root) = commitment {
            let own_home = db.load_actor_state::<String>("account/node-id")?;
            if own_home.as_deref() != Some(home)
                && crate::client::recipient_home::node_id(Some(home)).is_some()
                && crate::client::foreign_manifest::is_valid_source_root(root)
            {
                self.remember_source_home_from_sibling(root, home, &fingerprint)?;
            }
            if sync_siblings {
                self.stage_own_contact_home_pin_for_root(root)?;
            }
        }
        if changed {
            let _ = db.nudge_inbox_retries(now_unix_timestamp())?;
        }
        Ok(())
    }

    /// Backfills `identity.node.key_fingerprint` on same-node contacts that previously recorded
    /// `home_node_id == own_home` without a `node` locator, and nudges waiting backoff retries.
    pub(crate) fn heal_same_node_contact_pins(
        &self,
        own_home: &str,
        own_url: &str,
        own_fingerprint: &str,
    ) -> Result<usize, SdkError> {
        let fingerprint = crate::client::recipient_home::require_card_fingerprint(own_fingerprint)?;
        if own_url.is_empty() {
            return Err(ContactReason::InvalidCard.into());
        }
        let db = self.account_db()?;
        let mut healed = 0_usize;
        for key in db.actor_state_keys("directory/identity/")? {
            let Some(principal) = key.strip_prefix("directory/identity/") else {
                continue;
            };
            let Some(mut identity) = db.client_record("identity", principal)? else {
                continue;
            };
            if identity.get("home_node_id").and_then(Value::as_str) != Some(own_home)
                || stored_fingerprint(&identity).is_some()
            {
                continue;
            }
            if identity.get("root_source").is_none_or(Value::is_null)
                && identity.get("node").is_none_or(Value::is_null)
            {
                let source = self.contact_root_source(&identity)?;
                identity["root_source"] = json!(source);
            }
            identity["node"] = json!({"url": own_url, "key_fingerprint": fingerprint});
            db.persist_client_record("identity", principal, &identity)?;
            healed = healed.saturating_add(1);
        }
        if healed > 0 {
            let _ = db.nudge_inbox_retries(now_unix_timestamp())?;
        }
        Ok(healed)
    }

    pub(crate) fn contact_root_source(
        &self,
        identity: &Value,
    ) -> Result<ContactRootSource, SdkError> {
        let db = self.account_db()?;
        if let Some(root) = identity["contact_identity_commitment"].as_str()
            && db
                .contact_verification(root)?
                .is_some_and(|v| matches!(v.verification_state.as_str(), "verified" | "changed"))
        {
            return Ok(ContactRootSource::Verified);
        }
        if let Some(source) = identity.get("root_source").filter(|v| !v.is_null()) {
            return serde_json::from_value(source.clone()).map_err(SdkError::from);
        }
        // Prior card imports always retained their signed home-node locator. Unknown older
        // anchors remain immutable; only explicit lookup provenance is migrated as provisional.
        if identity.get("node").is_some_and(|node| !node.is_null()) {
            return Ok(ContactRootSource::Card);
        }
        if let Some(devices) = identity["devices"].as_array() {
            for device in devices {
                if let Some(id) = device["device_id"].as_str()
                    && self.account_db()?.device_directory_entry(id)?.is_some_and(|record| {
                        matches!(record.source.as_str(), "contact_lookup" | "contact.safety_number")
                    })
                {
                    return Ok(ContactRootSource::Lookup);
                }
            }
        }
        Ok(ContactRootSource::Card)
    }
    pub(crate) fn contact_replacement(
        &self,
        identity: &Value,
        principal: &str,
        new_root: &str,
        confirmed: Option<&str>,
    ) -> Result<Option<ContactRootChange>, SdkError> {
        let Some(old_root) = identity["contact_identity_commitment"].as_str() else {
            if confirmed.is_some() {
                return Err(ContactReason::RootConflict.into());
            }
            return Ok(None);
        };
        if old_root == new_root {
            if confirmed.is_some_and(|root| root != old_root) {
                return Err(ContactReason::RootConflict.into());
            }
            return Ok(None);
        }
        if self.contact_root_source(identity)? != ContactRootSource::Lookup {
            return Err(ContactReason::RootConflict.into());
        }
        let change = ContactRootChange {
            principal_id: principal.into(),
            previous_root_commitment: old_root.into(),
            proposed_root_commitment: new_root.into(),
        };
        match confirmed {
            None => Err(SdkError::ContactConfirmationRequired(Box::new(change))),
            Some(root) if root != old_root => Err(ContactReason::RootConflict.into()),
            Some(_) => Ok(Some(change)),
        }
    }
    pub(crate) fn clear_provisional_contact(
        &self,
        old: &Value,
        change: &ContactRootChange,
        own_root: &str,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        if let Some(devices) = old["devices"].as_array() {
            for device in devices {
                let Some(id) = device["device_id"].as_str() else { continue };
                let identity =
                    self.device_identity_for_root(&change.previous_root_commitment, id)?;
                if let Some(record) = db.client_record("device", identity.storage_key())?
                    && record["principal_commitment"].as_str()
                        == Some(&change.previous_root_commitment)
                {
                    self.remove_device_pair(&identity, "provisional_root_replaced")?;
                    db.remove_actor_state(&format!("directory/device/{}", identity.storage_key()))?;
                    db.remove_device_directory_root(&identity)?;
                }
            }
        }
        db.remove_actor_state(&format!("directory/identity/{}", change.principal_id))?;
        db.remove_actor_state(&format!(
            "directory/commitment/{}",
            change.previous_root_commitment
        ))?;
        let own = &self.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?.principal_id;
        db.replace_contact_link_root(
            own,
            own_root,
            &change.previous_root_commitment,
            &change.proposed_root_commitment,
        )?;
        let id = ramflux_protocol::hash_base64url(
            "ramflux.contact.root-change.v1",
            &ramflux_protocol::canonical_json_bytes(change)?,
        );
        db.append_journal(&format!("contact-root-change:{id}"),"safety.changed",&json!({"principal_id":change.principal_id,"reason":"provisional_root_replaced","previous_root_commitment":change.previous_root_commitment,"root_commitment":change.proposed_root_commitment}),now_unix_timestamp(),Some(&change.principal_id))?;
        Ok(())
    }
}
pub(crate) fn contact_link_id(left: &str, right: &str) -> Result<String, SdkError> {
    let pair = if left <= right { (left, right) } else { (right, left) };
    Ok(format!(
        "contact:{}",
        ramflux_protocol::hash_hex(
            "ramflux.contact.link.v2",
            &ramflux_protocol::canonical_json_bytes(&pair)?
        )
    ))
}
