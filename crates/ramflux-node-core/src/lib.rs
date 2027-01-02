// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Shared node-service runtime helpers.

#[cfg(all(feature = "durability-test-hooks", ramflux_production))]
compile_error!("durability-test-hooks must not be enabled in a production build");

#[cfg(all(feature = "itest-http", any(ramflux_production, ramflux_release_profile)))]
compile_error!("itest-http must not be enabled in release or production builds");

mod account_delete_mesh;
mod attachment_reader;
mod attachment_wire;
pub use account_delete_mesh::*;
pub use attachment_reader::*;
mod authority_refusal;
pub mod call_signal_trace;
mod config;
mod log_path;
pub(crate) mod redb_open;
pub use log_path::log_path;
mod node_directory_config;
mod node_push_config;
mod node_report_config;
pub use node_directory_config::{
    NodeDirectoryConfig, NodeDirectorySanctionMode, NodeDirectoryVerifyKey,
    load_node_directory_config, load_node_directory_config_file,
};
pub use node_push_config::{NodePushConfig, load_node_push_config, load_node_push_config_file};
pub mod push_handoff;
pub mod push_policy_stats;
pub use node_report_config::{
    NodeReportCentreConfig, NodeReportConfig, NodeReportRegionConfig, load_node_report_config,
    load_node_report_config_file,
};
mod durability_io;
#[cfg(any(test, feature = "durability-test-hooks"))]
pub mod durability_test_hooks;
mod fatal_durability;
pub mod username_directory;
pub use attachment_wire::*;
pub use authority_refusal::*;
pub use ramflux_core::environment;
pub use ramflux_core::version;
mod error;
mod federation_attachment;
mod federation_crypto;
mod federation_delivery;
mod federation_state;
pub use federation_attachment::{
    ATTACHMENT_RENEWAL_CAPABILITY, AttachmentAuthorityBook, AuthorityAdoption, AuthorityPin,
    FederationAttachmentAuthority, PeerRenewalFacts, PinAnswer, Withdrawn, admit_peer_renewal,
};
mod federation_store;
mod federation_types;
mod federation_wake;
mod foreign_device_heads;
mod foreign_device_store;
mod franking;
mod gateway_auth;
mod gateway_frames;
mod gateway_state;
mod home_migration_store;
mod home_node_migration;
mod report_receipt;
pub use home_migration_store::{
    AttestMigration, AttestedHome, CommitMigration, FenceOutcome, FloorObservation, HomeFloor,
    MAX_CACHED_VERDICTS, MAX_FLOOR_ANCHORS, MigrationAdmission, MigrationBacklogCursor,
    MigrationDrainEntry, MigrationDrainOutcome, MigrationDrainState, MigrationEndpoints,
    MigrationNode, MigrationOperation, MigrationPeer, MigrationRole, PrepareMigration,
    SealedMigration,
};
#[cfg(test)]
mod http_response_tests;
mod http_support;
mod source_privacy;
pub use source_privacy::{source_ip_hash, source_ip_hash_with_key};
mod custody_authority;
mod custody_ingress;
mod custody_listener_resources;
mod custody_population_map;
pub use custody_ingress::{
    CustodyIngressLimiter, CustodyIngressPermit, CustodyIssuanceSettings, CustodyPoolSettings,
    custody_auth_timeout, custody_source_prefixes,
};
pub use custody_listener_resources::{
    ListenerAcceptBackoff, custody_accept, custody_accept_tcp, custody_listener_resources,
};
mod identity_authority;
pub use custody_authority::CustodyPublication;
mod entry_bound;
mod entry_fetch;
mod inbox;
mod inbox_page;
pub use entry_bound::{ENTRY_FRAME_BYTE_CAP, check_entry_bound, single_entry_frame_size};
pub use entry_fetch::{EntryFetchError, EntryGoneReason, InboxEntryResponse};
pub use inbox_page::{
    KnownLoss, PAGE_BYTE_CAP, PageEntryRecord, PageError, PageReason, ResumePage,
};
mod dm_order;
mod group_dispatch;
mod group_wire;
pub mod large_group;
mod lifecycle;
mod mesh_identity;
mod mls_header;
mod mvp1_registry;
mod registration_receipts;
mod router_identity_authority;
pub use identity_authority::DeviceSetPublishRequest;
mod node_secret;
mod push_registration;
pub use node_secret::NodeSecret;
pub use push_registration::*;
mod forwarded_delivery;
mod notify;
mod notify_wal;
pub mod open_account;
pub mod pairing_relay;
mod perf_metrics;
mod redb_store;
mod relay;
mod replay_guard;
mod retention;
mod router;
pub mod send_authority;
pub use forwarded_delivery::*;
mod router_abuse;
mod router_lifecycle;
mod router_store;
mod router_wal;
mod service_signing;
mod session;
mod shutdown;
mod signaling;
mod voice;
pub use voice::*;

pub use config::*;
pub use dm_order::{
    DmCaller, DmCommitEntry, DmGroupKind, DmOrderOp, DmOrderReply, DmOrderService, DmRefusal,
    DmSince, DmStatus, DmSubmit, DmSubmitFlag,
};
pub use error::NodeCoreError;
pub use federation_crypto::{
    FederatedEnvelopeForwardVerifyTimings, sign_federated_dm_order,
    sign_federated_envelope_forward, sign_federation_key_rotation, sign_federation_server_record,
    sign_federation_server_record_with_seed, verify_federated_dm_order,
    verify_federated_envelope_forward, verify_federated_envelope_forward_with_timings,
    verify_federation_server_record,
};
pub(crate) use federation_crypto::{
    choose_srv_record, has_overlap, is_bootstrap_ip_literal, verify_federation_handshake,
    verify_federation_key_rotation, verify_node_invitation,
};
pub use federation_state::{BadNodeAdvisory, FederationTrustState};
pub use federation_store::{
    AuthorityHistory, FederationInboundForwardSeenRecord, FederationInboundForwardSeenState,
    FederationIngressLimits, FederationOutboundDeadLetter, FederationOutboundSpoolEntry,
    FederationRedbStore, MAX_AUTHORITY_NODES,
};
pub use federation_types::*;
pub use federation_wake::*;
pub use franking::*;
pub use gateway_auth::{
    gateway_open_hash, validate_gateway_auth, validate_gateway_auth_source,
    validate_gateway_auth_with_replay,
};
pub use gateway_frames::*;
pub use gateway_state::*;
pub use group_dispatch::{dispatch as run_group_op, refusal_reply as group_refusal_reply};
pub use group_wire::{
    BlobPutHead, CREATE_SCOPE as GROUP_CREATE_SCOPE, GROUP_BODY_B64_MAX, GROUP_BODY_MAX_BYTES,
    GROUP_HOST_ROUTER_PATH, GroupDirectKind, GroupHostCall, GroupHostReply, UploadCap,
    blob_put_head as group_blob_put_head, decode_b64 as group_decode_b64,
    decode_body as group_decode_body, frame_op_allowed as group_frame_op_allowed,
};
pub use home_node_migration::*;
pub use http_support::*;
pub use inbox::*;
pub use lifecycle::*;
pub use mesh_identity::*;
pub use mvp1_registry::*;
pub use notify::*;
pub use notify_wal::*;
pub use perf_metrics::{
    NodePerfSnapshot, node_perf_reset, node_perf_snapshot, record_gateway_quic_request_read_us,
    record_gateway_quic_response_write_us, record_gateway_submit_decode_us,
    record_gateway_submit_received, record_gateway_submit_response_encode_us,
    record_gateway_submit_router_us, record_gateway_submit_total_us,
    record_router_submit_completed, record_router_submit_decode_us,
    record_router_submit_dispatch_us, record_router_submit_lock_wait_us,
    record_router_submit_response_us, record_router_submit_save_us, record_router_submit_started,
    record_router_submit_target_local_us, record_router_submit_target_remote_us,
    record_router_submit_total_us,
};
pub(crate) use perf_metrics::{
    record_router_ack, record_router_envelope_accepted, record_router_replay_guard_check,
    record_router_replay_guard_check_us, record_router_replay_guard_redb_write,
    record_router_save_begin_write_us, record_router_save_commit_us, record_router_save_inbox_us,
    record_router_save_mutation_us, record_router_save_replay_guard_us,
    record_router_save_total_us, record_router_snapshot_save, record_router_wal_batch,
    record_router_wal_submit_backpressure_yield,
};
pub(crate) use redb_store::{
    FEDERATION_BAD_NODE_ADVISORY_KEY, FEDERATION_DISCOVERY_PIN_KEY,
    FEDERATION_HANDSHAKE_REPLAY_KEY, FEDERATION_INBOUND_FORWARD_SEEN_TABLE,
    FEDERATION_INVITATION_STATE_KEY, FEDERATION_LIFECYCLE_TOMBSTONE_KEY,
    FEDERATION_NEGOTIATED_CAPABILITIES_KEY, FEDERATION_NODE_SIGNING_SEED_KEY,
    FEDERATION_OUTBOUND_SPOOL_TABLE, FEDERATION_ROUTE_STATE_KEY, FEDERATION_STATE_TABLE,
    GATEWAY_CHALLENGE_STATE_KEY, GATEWAY_PRE_AUTH_POLICY_KEY, GATEWAY_STATE_TABLE,
    NOTIFY_CREDENTIAL_TABLE, NOTIFY_PROVIDER_ATTEMPT_TABLE, NOTIFY_QUEUE_ENTRY_TABLE,
    NOTIFY_QUEUE_KEY, NOTIFY_QUEUE_TABLE, NOTIFY_ROUTE_TABLE, RELAY_CACHE_KEY, RELAY_CACHE_TABLE,
    RELAY_CHUNK_ENTRY_TABLE, RELAY_TOMBSTONE_TABLE, RETENTION_STATE_KEY, RETENTION_STATE_TABLE,
    ROUTER_ABUSE_REPORT_KEY, ROUTER_ABUSE_REPORT_TABLE, ROUTER_CURSOR_STATE_TABLE,
    ROUTER_DEACTIVATED_TARGET_TABLE, ROUTER_DEACTIVATED_TARGETS_KEY, ROUTER_DELETED_TARGET_TABLE,
    ROUTER_DELETED_TARGETS_KEY, ROUTER_HOME_NODE_MIGRATION_KEY, ROUTER_HOME_NODE_ROUTE_KEY,
    ROUTER_IDENTITY_LINEAGE_EVENTS_KEY, ROUTER_IDENTITY_LINEAGE_HEADS_KEY,
    ROUTER_IDENTITY_REGISTRY_KEY, ROUTER_INBOX_ENTRY_TABLE, ROUTER_INBOX_SLICE_KEY,
    ROUTER_LIFECYCLE_RECORD_TABLE, ROUTER_LIFECYCLE_STATE_KEY, ROUTER_LIFECYCLE_TOMBSTONE_KEY,
    ROUTER_LIFECYCLE_TOMBSTONE_TABLE, ROUTER_LOCAL_DELIVERY_ENVELOPE_TABLE,
    ROUTER_REPLAY_GUARD_STATE_KEY, ROUTER_REPLAY_TUPLE_TABLE, ROUTER_SESSION_CHECKPOINT_KEY,
    ROUTER_SESSION_ENTRY_TABLE, ROUTER_SNAPSHOT_TABLE, SIGNALING_STATE_KEY, SIGNALING_STATE_TABLE,
    load_snapshot, open_redb_with_table, save_snapshot, save_snapshot_batch,
    serialize_snapshot_value,
};
pub use relay::*;
pub use replay_guard::*;
pub use report_receipt::{
    NodeReportReceipt, append_node_report_receipt, verify_bound_node_report_receipt,
};
pub use retention::*;
pub use router::*;
pub use router_store::key_packages::{
    FetchedKeyPackage, KeyPackageFetchLimits, KeyPackageFetchResponse, KeyPackagePublishOutcome,
    KeyPackagePublishRequest, KeyPackageRefusal, KeyPackageStatusResponse,
};
pub use router_store::publication;
pub use router_store::{
    AccountDeleteCoordinator, AccountDeleteOutboxEntryV1, CustodyPublicationBudgetRow,
    DELETED_ACCOUNT_TOMBSTONE_SCHEMA, DeletedAccountTombstoneV1, IdentityJournalDiscardReport,
    RouterRedbStore, SubmissionLease,
};
pub use router_wal::*;
pub use service_signing::*;
pub use session::*;
pub use shutdown::*;
pub use signaling::*;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

#[cfg(test)]
mod tests;

mod principal_directory;
pub use principal_directory::PrincipalLookupRequest;
mod device_namespace;
mod device_source;

mod custody_sessions;
pub use custody_sessions::NATIVE_SESSION_GRANT_SECONDS;

mod custody_delivery;
mod custody_service;
pub use custody_service::{CustodyService, CustodyTlsContext};

mod custody_budget_log;
pub use custody_budget_log::CustodyAdmissionRefusal;
mod home_migration_admission;
mod home_migration_budget;
mod home_migration_courier;
mod home_migration_discovery;
mod home_migration_network;
mod home_migration_operations;
mod home_migration_peer;
mod home_migration_peer_dispatch;
mod home_migration_preflight;
mod home_migration_read_budget;
mod home_migration_reads;
mod home_migration_reply;
mod home_migration_resolve;
pub use home_migration_discovery::HOME_MIGRATION_CAPABILITY;
pub use home_migration_network::{
    LocalMigrationAction, LocalMigrationReply, LocalMigrationRequest, MIGRATION_LOCAL_PATH,
    MIGRATION_PEER_PATH, MigrationPeerRequest, migration_hop_budget, migration_hop_deadline,
};
pub use home_migration_peer::{MigrationPeerCall, MigrationPeerReply};
mod home_migration_service;
pub use home_migration_service::{HomeMigrationMesh, HomeMigrationService};

mod home_migration_release;
pub use home_migration_release::{HOME_MIGRATION_RELEASE_GATE, home_migration_enabled};
mod device_pairing_release;
pub use device_pairing_release::{
    DEVICE_PAIRING_CAPABILITY, PRIMARY_TRANSFER_FULL_CAPABILITY, device_pairing_enabled,
};
mod gateway_client_capabilities;
pub use gateway_client_capabilities::{
    published_gateway_client_capabilities, router_echo_gateway_client_capabilities,
    select_gateway_client_capabilities,
};

pub use router_store::sender_retry;

pub use router::PreparedFanout;

mod session_push;
pub use session_push::*;

mod ephemeral;
#[cfg(any(test, feature = "test-support"))]
pub use ephemeral::EphemeralDurableSnapshot;
pub use ephemeral::{
    EPHEMERAL_CAPABILITY_BOUND, EPHEMERAL_REASSERTION_ITEM_BOUND, EPHEMERAL_REPLAY_BOUND,
    EPHEMERAL_REPLAY_BUDGET_BYTES, EPHEMERAL_REPLAY_ENTRY_BYTES, EphemeralDropReason,
    EphemeralReassertionError, EphemeralReplayAdmit, EphemeralRouteGate, EphemeralRouteRequest,
    EphemeralRouteResponse, EphemeralRouteResult, ephemeral_replay_digest,
};

mod session_push_frames;
pub use session_push_frames::*;

mod logical_snapshot;
pub use logical_snapshot::{LogicalWal, logical_redb_rows, logical_wal_records};
