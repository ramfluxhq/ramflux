// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

pub mod a2i;
pub mod account;
mod account_authority;
mod app_lock;
pub(crate) mod attachment_diagnostics;
pub(crate) mod attachment_roster;
mod backup_activation;
pub(crate) mod call;
pub mod contact;
mod contact_readd;
pub(crate) mod contact_requests;
pub(crate) mod contact_resolution;
pub(crate) mod contact_roots;
mod contact_safety_preview;
pub(crate) mod contact_verification_cas;
pub mod conversation;
pub(crate) mod conversation_projection;
mod deferred_attachment;
pub(crate) mod device_label;
pub(crate) mod device_unlock;
pub(crate) mod foreign_manifest;
pub(crate) mod manifest_demand;
pub(crate) mod manifest_reuse;
pub(crate) mod recipient_home;
pub(crate) mod trust_pins;
pub(crate) use deferred_attachment::job::{FetchBinding, FetchFence, FetchPreparation};
pub(crate) mod agent_activity;
pub(crate) mod agent_custody;
pub(crate) mod agent_custody_calls;
pub(crate) mod agent_rebind;
pub(crate) mod agent_record_sync;
pub(crate) mod application_outbox;
mod authored_delete;
mod authored_send;
#[cfg(test)]
mod authored_send_owner_tests;
pub(crate) mod block_sync;
pub(crate) mod delivery_receipts;
pub mod dm;
pub mod dm_session;
pub mod federation;
pub(crate) mod generated_call;
mod generated_capacity;
pub(crate) mod generated_content;
pub(crate) mod generated_control;
mod generated_delete_fence;
mod generated_edit_retirement;
mod generated_fields;
mod generated_history;
pub(crate) use generated_history::is_history_not_ready as generated_history_not_ready;
mod generated_identity;
mod generated_pending_edit;
mod generated_receipts;
mod generated_restore;
pub(crate) mod generated_surface;
pub mod home_migration;
pub mod identity;
pub mod identity_authority;
pub(crate) mod inbox_failure;
pub(crate) mod layer_renewal;
#[cfg(test)]
mod legacy_activation_guard_tests;
pub mod mcp_a2ui;
pub(crate) mod message_mutations;
mod native_branch;
mod native_safety;
#[cfg(test)]
pub(crate) mod native_test_support;
// `testing_calls` is `feature = "test-support"` and is linked into dependents
// without `cfg(test)`. This file is the same MLS fixture those callers use.
// `test-support` is rejected on production builds, so it never ships there.
#[cfg(any(test, feature = "test-support"))]
#[path = "native_test_support/mls.rs"]
pub(crate) mod mls_test_fixture;
pub mod object;
mod open_conversations;
mod own_contact;
pub(crate) use own_contact::contact_link_restricted;
pub(crate) mod own_device_copy;
pub mod own_device_sync;
mod own_sent_delivery;
pub(crate) mod own_sent_message;
mod private_prekeys;
pub(crate) mod raw_inner_origin;
mod raw_inner_reparse;
mod receipt_bindings;
pub mod recovery;
pub use raw_inner_reparse::ReparseProgress;
mod generated_updates;
pub(crate) mod reply_outbox;
pub(crate) mod routed;
pub mod self_sync;
pub mod storage;
pub(crate) mod surface;
pub(crate) mod target_selection;
pub(crate) mod task;
pub mod typed_messages;
pub mod typed_read_model;
pub mod typing;
mod unsupported_view;
pub(crate) mod voice_played;
pub(crate) mod voice_transcript;

#[cfg(test)]
mod activation_guard_tests;
#[cfg(test)]
mod conv_msg_controls_tests;
#[cfg(test)]
mod idle_pq_cache_tests;
#[cfg(test)]
mod personal_notepad_tests;
#[cfg(test)]
mod voice_note_tests;

use crate::prelude::*;

type HeldManifests = std::cell::RefCell<BTreeMap<String, crate::SdkDeviceManifestResponse>>;

pub(crate) type OwnContactRoster = (u64, usize, String);
pub(crate) type OwnContactRosterPair = (Option<OwnContactRoster>, Option<u64>);
pub(crate) type OwnContactRosterSnapshot =
    (ramflux_storage::WriterStamp, String, String, Option<OwnContactRoster>, Option<u64>);

#[derive(Clone, Debug, Default)]
pub(crate) struct SteadyBackfillStamps {
    pub backup_outbound_ready: Option<ramflux_storage::WriterStamp>,
    pub self_sync_barrier: Option<(ramflux_storage::WriterStamp, self_sync::refresh::Generation)>,
    pub self_sync_bootstrap: Option<(ramflux_storage::WriterStamp, String, String)>,
    pub self_sync_publications: Option<(ramflux_storage::WriterStamp, String, String)>,
    pub self_sync_empty_repairs:
        Option<(ramflux_storage::WriterStamp, Option<self_sync::refresh::Generation>)>,
    pub block_bootstrap: Option<(ramflux_storage::WriterStamp, i64, String, String)>,
    pub history_bootstrap: Option<(ramflux_storage::WriterStamp, String, String)>,
    pub own_contact_roster_snapshot: Option<OwnContactRosterSnapshot>,
    pub own_contact_backfill_complete: Option<(ramflux_storage::WriterStamp, String, String)>,
}

pub struct RamfluxClient {
    pub(crate) ephemeral_seals: std::cell::RefCell<typing::EphemeralSeals>,
    pub(crate) inbox_drain: std::cell::Cell<crate::ephemeral::receiver::InboxDrainGate>,
    pub(crate) inbox_prerequisite_ready: std::cell::Cell<bool>,
    pub(crate) typing_receiver: std::cell::RefCell<typing::TypingReceiver>,
    /// Bounded receive preparations; plaintext and guarded MLS writes belong to one envelope.
    pub(crate) pending_routed_opens:
        std::cell::RefCell<std::collections::BTreeMap<[u8; 32], routed::PendingOpen>>,
    /// Sealed DM messages kept for retries (seal once, spec §3.3 S-6).
    pub(crate) seal_cache: std::cell::RefCell<crate::mls::channel::SealCache>,
    pub(crate) typing_sender: std::cell::RefCell<typing::sender::TypingSender>,
    pub(crate) self_sync_live_generation: std::cell::Cell<Option<u64>>,
    pub(crate) self_sync_restore_clock:
        std::cell::RefCell<Option<self_sync::restore::RefreshClock>>,
    pub(crate) native_head_freshness: std::cell::RefCell<identity_authority::NativeHeadFreshness>,
    pub(crate) manifest_demand: manifest_demand::ManifestDemand,
    pub(crate) manifest_reuse: std::cell::RefCell<manifest_reuse::ManifestReuse>,
    /// Test scaffolding only, true by default in tests: fixtures that build a peer's input by
    /// sealing do not run the sender's per-send authority fetch. Tests of send authorization set
    /// it false first. Compiled only for tests and the `test-support` feature, which production
    /// and release builds refuse.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) scaffold_seal_without_fetch: std::cell::Cell<bool>,
    pub(crate) verified_authority_cache:
        std::cell::RefCell<Box<identity_authority::VerifiedAuthorityCache>>,
    pub(crate) verified_durable_authority: std::cell::RefCell<crate::custody::PublicAuthorityCache>,
    pub(crate) steady_backfill_stamps: std::cell::RefCell<Box<SteadyBackfillStamps>>,
    pub(crate) verified_envelope_signatures:
        std::cell::RefCell<Option<Box<routed::VerifiedEnvelopeCache>>>,
    pub(crate) born_v3_account: Option<Box<crate::custody::BornAccount>>,
    pub(crate) born_v3_vault: Option<std::sync::Arc<dyn crate::custody::PrimaryVault>>,
    // Fetched compare material. Preview keeps it here; only a successful CAS commit stores it.
    pub(crate) held_manifests: HeldManifests,
    pub(crate) voice_calls: BTreeMap<String, call::state::LiveCall>,
    /// Process-fixed media owner. External until the daemon config or
    /// [`Self::fix_in_process_media_ownership`] binds it. Never serialized.
    pub(crate) media_ownership: crate::bus::protocol::MediaOwnership,
    pub(crate) media_ownership_bound: bool,
    pub(crate) pcm_carrier: call::media_owner::PcmCarrier,
    /// The one in-process media session for this account writer. Boxed so an empty
    /// account does not carry the session in every moved client future.
    pub(crate) in_process_media: Option<Box<call::media_owner::OwnedMedia>>,
    /// This account's voice peer connections. Not shared with other accounts.
    pub(crate) voice: std::sync::Arc<call::voice_link::VoiceHub>,
    pub(crate) media_connection_generation: std::cell::RefCell<Option<String>>,
    pub(crate) media_reservation: call::media_owner::AudioReservation,
    // One account-owned plan crosses the synchronous receive transaction's commit boundary.
    // It is never shared across accounts, held over an await, or serialized with media secrets.
    pub(crate) voice_transition: std::cell::RefCell<Option<(String, Box<call::state::LiveCall>)>>,
    pub(crate) node_relay_options: Option<crate::object::RelayTransferOptions>,
    pub(crate) profile_read_cache:
        std::cell::RefCell<Option<Box<identity_authority::profile_read::ProfileReadCache>>>,
    pub(crate) identity_root: Option<IdentityRoot>,
    pub(crate) reader_device_identity: Option<ramflux_crypto::RootQualifiedDeviceRef>,
    pub(crate) reader_principal_id: Option<String>,
    // Public authority files are read directly; readers never open the mutable index.
    pub(crate) reader_account_root: Option<PathBuf>,
    pub(crate) device_branch: Option<DeviceBranch>,
    pub(crate) account_index: Option<AccountIndex>,
    /// Statement cache of the account writer this client opens; wake fetch uses `Compact`.
    pub(crate) account_statement_cache: ramflux_storage::StatementCache,
    pub(crate) vault_secret_source: Option<Box<dyn VaultSecretSource>>,
    pub(crate) vault_secret_source_is_custom: bool,
    pub(crate) active_account_db: Option<AccountDb>,
    pub(crate) object_store: ObjectStore,
    /// Production stays `None`. A send with prepares then returns `authority_unavailable`.
    pub(crate) attachment_plane: Option<std::sync::Arc<dyn crate::attachment_send::Plane>>,
    /// Set only while one attachment message is being authored; binds its grants to the id.
    pub(crate) attachment_binding: Option<crate::attachment_send::Binding>,
    pub(crate) conversation_send: Option<crate::attachment_send::send_reconcile::Context>,
    pub(crate) username_connection: crate::username_directory::UsernameConnection,
    pub(crate) mcp_registry: McpRegistry,
    #[cfg(test)]
    pub(crate) native_bus_fixture: Option<Box<native_test_support::bus::Material>>,
}

impl Default for RamfluxClient {
    fn default() -> Self {
        Self {
            #[cfg(test)]
            native_bus_fixture: None,
            ephemeral_seals: std::cell::RefCell::default(),
            inbox_drain: std::cell::Cell::default(),
            inbox_prerequisite_ready: std::cell::Cell::new(false),
            typing_receiver: std::cell::RefCell::default(),
            pending_routed_opens: std::cell::RefCell::default(),
            seal_cache: std::cell::RefCell::default(),
            typing_sender: std::cell::RefCell::default(),
            self_sync_live_generation: std::cell::Cell::new(None),
            self_sync_restore_clock: std::cell::RefCell::default(),
            native_head_freshness: std::cell::RefCell::default(),
            manifest_demand: manifest_demand::ManifestDemand::default(),
            manifest_reuse: std::cell::RefCell::default(),
            #[cfg(any(test, feature = "test-support"))]
            scaffold_seal_without_fetch: std::cell::Cell::new(true),
            verified_authority_cache: std::cell::RefCell::default(),
            verified_durable_authority: std::cell::RefCell::default(),
            steady_backfill_stamps: std::cell::RefCell::default(),
            verified_envelope_signatures: std::cell::RefCell::default(),
            born_v3_account: None,
            born_v3_vault: None,
            held_manifests: std::cell::RefCell::new(BTreeMap::new()),
            voice_calls: BTreeMap::new(),
            media_ownership: crate::bus::protocol::MediaOwnership::External,
            media_ownership_bound: false,
            pcm_carrier: call::media_owner::PcmCarrier::Bridge,
            in_process_media: None,
            voice: call::voice_link::VoiceHub::new(),
            media_reservation: std::cell::RefCell::default(),
            media_connection_generation: std::cell::RefCell::default(),
            voice_transition: std::cell::RefCell::new(None),
            node_relay_options: None,
            profile_read_cache: std::cell::RefCell::new(None),
            identity_root: None,
            reader_device_identity: None,
            reader_principal_id: None,
            reader_account_root: None,
            device_branch: None,
            account_index: None,
            account_statement_cache: ramflux_storage::StatementCache::default(),
            vault_secret_source: None,
            vault_secret_source_is_custom: false,
            active_account_db: None,
            object_store: ObjectStore::new(),
            attachment_plane: None,
            attachment_binding: None,
            conversation_send: None,
            username_connection: crate::username_directory::UsernameConnection::default(),
            mcp_registry: McpRegistry::new(),
        }
    }
}

impl RamfluxClient {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn account_index(&self) -> Result<&AccountIndex, SdkError> {
        self.account_index.as_ref().ok_or(SdkError::AccountIndexNotOpen)
    }

    pub(crate) fn account_db(&self) -> Result<&AccountDb, SdkError> {
        self.active_account_db.as_ref().ok_or(SdkError::AccountDbNotUnlocked)
    }

    pub(crate) fn vault_secret_source(&self) -> Result<&dyn VaultSecretSource, SdkError> {
        self.vault_secret_source.as_deref().ok_or(SdkError::AccountIndexNotOpen)
    }

    pub(crate) fn note_inbox_prerequisite_ready(&self) {
        self.inbox_prerequisite_ready.set(true);
    }

    pub(crate) fn take_inbox_prerequisite_ready(&self) -> bool {
        self.inbox_prerequisite_ready.replace(false)
    }
}

mod own_device_history_authority;
