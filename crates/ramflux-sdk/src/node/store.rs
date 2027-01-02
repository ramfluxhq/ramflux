// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Durable daemon-level pins, defaults, and local enabled settings.
use super::{
    BTreeMap, Deserialize, NodePinSource, NodeProfile, Path, SdkError, Serialize,
    WellKnownClientRecord, Write, node_error, verify_client_discovery_record,
};
#[derive(Clone)]
pub(crate) struct PendingNode {
    pub record: WellKnownClientRecord,
    pub cache_until: u64,
}

#[derive(Clone, Default, Deserialize, Serialize)]
pub(crate) struct NodeStore {
    pub profiles: BTreeMap<String, NodeProfile>,
    pub default_node_id: Option<String>,
    #[serde(skip)]
    pub pending: BTreeMap<String, PendingNode>,
    /// Factory profiles whose key differs from the stored pin. Process-local:
    /// adoption waits until the node presents that key.
    #[serde(skip)]
    pub(crate) shipped_builtins: BTreeMap<String, NodeProfile>,
}

impl NodeStore {
    pub(crate) fn load(root: &Path, builtins: &[NodeProfile]) -> Result<Self, SdkError> {
        let path = root.join("nodes.json");
        let mut store: Self = if path.exists() {
            serde_json::from_slice(&std::fs::read(path)?)?
        } else {
            Self::default()
        };
        for profile in builtins {
            if !profile.builtin
                || profile.pin_source != NodePinSource::Builtin
                || !ramflux_protocol::decode_base64url(&profile.node_public_key)
                    .is_ok_and(|key| key.len() == 32)
            {
                return Err(node_error("built-in profiles require a factory public key pin"));
            }
            if !store.profiles.contains_key(&profile.node_id) {
                store.profiles.insert(profile.node_id.clone(), profile.clone());
            } else if store
                .profiles
                .get(&profile.node_id)
                .is_some_and(|existing| existing.node_public_key != profile.node_public_key)
            {
                store.shipped_builtins.insert(profile.node_id.clone(), profile.clone());
            }
        }
        let mut changed = false;
        for profile in store.profiles.values_mut() {
            if !profile.discovery_url.is_empty()
                && let Ok(origin) = profile.discovery_origin()
                && origin != profile.discovery_url
            {
                profile.discovery_url = origin;
                changed = true;
            }
        }
        if changed && let Err(error) = store.save(root) {
            tracing::warn!(%error, "node URL migration write-back failed; using normalized profiles in memory");
        }
        Ok(store)
    }

    /// The discovery origin (port included) this data root stores for `node_id`.
    ///
    /// Read-only: it neither adds built-in profiles nor writes the store back.
    /// `None` when the node is not stored or its profile carries no discovery URL.
    ///
    /// # Errors
    /// An unreadable or malformed node store, or a stored URL that is not an HTTP(S) origin.
    pub(crate) fn stored_discovery_origin(
        root: &Path,
        node_id: &str,
    ) -> Result<Option<String>, SdkError> {
        let bytes = match std::fs::read(root.join("nodes.json")) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let store: Self = serde_json::from_slice(&bytes)?;
        store
            .profiles
            .get(node_id)
            .filter(|profile| !profile.discovery_url.is_empty())
            .map(NodeProfile::discovery_origin)
            .transpose()
    }

    pub(crate) fn save(&self, root: &Path) -> Result<(), SdkError> {
        std::fs::create_dir_all(root)?;
        let path = root.join("nodes.json");
        let temporary = root.join("nodes.json.tmp");
        let mut file = crate::platform::fs::open_owner_only_truncate(&temporary)?;
        file.write_all(&serde_json::to_vec_pretty(self)?)?;
        file.sync_all()?;
        std::fs::rename(temporary, path)?;
        crate::platform::fs::sync_path(root)?;
        Ok(())
    }

    pub(crate) fn selected(
        &self,
        id: Option<&str>,
        allow_disabled: bool,
    ) -> Result<Option<NodeProfile>, SdkError> {
        let Some(id) = id.or(self.default_node_id.as_deref()) else {
            return Ok(None);
        };
        let profile = self.profiles.get(id).ok_or_else(|| node_error("unknown node"))?;
        if !allow_disabled && !profile.enabled {
            return Err(node_error("node is disabled for new accounts"));
        }
        Ok(Some(profile.clone()))
    }

    pub(crate) fn confirmed_for_new_account(&self, id: &str) -> Result<NodeProfile, SdkError> {
        let profile = self.profiles.get(id).ok_or(SdkError::NoNodeSelected)?;
        if !profile.enabled {
            return Err(SdkError::NoNodeSelected);
        }
        Ok(profile.clone())
    }

    pub(crate) fn observe(&mut self, record: &WellKnownClientRecord) -> bool {
        if let Some(profile) = self.profiles.get_mut(&record.node_id)
            && profile.node_public_key != record.node_public_key
        {
            profile.safety_warnings.insert("key_changed".to_owned());
            return true;
        }
        false
    }

    /// True when this process was given a built-in profile whose key is `presented`.
    pub(crate) fn shipped_builtin_key_matches(&self, node_id: &str, presented: &str) -> bool {
        self.shipped_builtins
            .get(node_id)
            .is_some_and(|shipped| shipped.node_public_key == presented)
    }

    /// Record a presented discovery key.
    ///
    /// A built-in `key_changed` warning clears only when the shipped factory key
    /// matches `record`, or when `rotation` verifies under the stored pin.
    /// Other profiles keep [`Self::observe`]. Presenting the stored key again
    /// does not clear a warning.
    pub(crate) fn apply_presented_key(
        &mut self,
        record: &WellKnownClientRecord,
        rotation: Option<&ramflux_protocol::BuiltinNodeKeyRotation>,
        now: u64,
    ) -> bool {
        let Some(profile) = self.profiles.get(&record.node_id) else {
            return false;
        };
        let builtin = profile.builtin;
        let pinned = profile.node_public_key.clone();
        if builtin && pinned != record.node_public_key {
            if self.shipped_builtin_key_matches(&record.node_id, &record.node_public_key) {
                self.adopt_builtin_key(&record.node_id, &record.node_public_key);
                return true;
            }
            if let Some(statement) = rotation {
                match ramflux_protocol::verify_builtin_node_key_rotation(
                    statement,
                    &record.node_id,
                    &pinned,
                    &record.node_public_key,
                    now,
                ) {
                    Ok(()) => {
                        self.adopt_builtin_key(&record.node_id, &record.node_public_key);
                        return true;
                    }
                    Err(error) => {
                        tracing::warn!(%error, "built-in key rotation refused");
                    }
                }
            }
        }
        self.observe(record)
    }

    fn adopt_builtin_key(&mut self, node_id: &str, new_key: &str) {
        if self.shipped_builtin_key_matches(node_id, new_key) {
            self.shipped_builtins.remove(node_id);
        }
        if let Some(profile) = self.profiles.get_mut(node_id) {
            new_key.clone_into(&mut profile.node_public_key);
            profile.safety_warnings.remove("key_changed");
        }
    }

    pub(crate) fn confirm(
        &mut self,
        record: WellKnownClientRecord,
        source: NodePinSource,
        expected: Option<&str>,
        now: u64,
    ) -> Result<NodeProfile, SdkError> {
        verify_client_discovery_record(&record, now)?;
        if record.expires_at <= now {
            return Err(node_error("discovery candidate expired; add again"));
        }
        if expected.is_some_and(|key| key != record.node_public_key) {
            return Err(node_error("expected public key does not match discovery record"));
        }
        if source == NodePinSource::Builtin {
            return Err(node_error("built-in profiles must be injected at daemon startup"));
        }
        if source != NodePinSource::Tofu && expected != Some(record.node_public_key.as_str()) {
            return Err(node_error(
                "operator or invitation confirmation requires a matching expected_public_key",
            ));
        }
        let mut profile = NodeProfile::from_record(record, now);
        profile.pin_source = source;
        if let Some(existing) = self.profiles.get(&profile.node_id) {
            if existing.builtin {
                return Err(node_error("built-in profile cannot be replaced through discovery"));
            }
            if existing.node_public_key != profile.node_public_key && source == NodePinSource::Tofu
            {
                return Err(node_error(
                    "node key changed; explicit operator or invitation pin required",
                ));
            }
            if existing.pin_source != NodePinSource::Tofu && source == NodePinSource::Tofu {
                return Err(node_error("cannot downgrade a trusted pin to TOFU"));
            }
            profile.enabled = existing.enabled;
            profile.safety_warnings.extend(existing.safety_warnings.clone());
        }
        if source != NodePinSource::Tofu {
            profile.safety_warnings.clear();
        }
        self.profiles.insert(profile.node_id.clone(), profile.clone());
        Ok(profile)
    }

    /// Refresh discovery metadata and expiry in place for an already-pinned node whose key matches
    /// and carries no `key_changed` warning. Preserves local `enabled`, `pin_source`, `builtin`,
    /// `discovery_url`, and existing `safety_warnings`.
    pub(crate) fn refresh_verified_profile(
        &mut self,
        record: WellKnownClientRecord,
        now: u64,
    ) -> Result<Option<NodeProfile>, SdkError> {
        verify_client_discovery_record(&record, now)?;
        if record.expires_at <= now {
            return Ok(None);
        }
        let Some(existing) = self.profiles.get(&record.node_id) else {
            return Ok(None);
        };
        if existing.node_public_key != record.node_public_key
            || existing.safety_warnings.contains("key_changed")
        {
            return Ok(None);
        }
        let mut fresh = NodeProfile::from_record(record, now);
        fresh.discovery_url.clone_from(&existing.discovery_url);
        fresh.pin_source = existing.pin_source;
        fresh.enabled = existing.enabled;
        fresh.builtin = existing.builtin;
        fresh.safety_warnings.clone_from(&existing.safety_warnings);
        self.profiles.insert(fresh.node_id.clone(), fresh.clone());
        Ok(Some(fresh))
    }
}
