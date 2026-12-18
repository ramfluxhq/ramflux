// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

pub const EVENT: &str = "ramflux.event.v1";
pub const ENVELOPE: &str = "ramflux.envelope.v1";
pub const OBJECT: &str = "ramflux.object.v1";
pub const CHUNK_PLAIN: &str = "ramflux.chunk.plain.v1";
pub const CHUNK_CIPHER: &str = "ramflux.chunk.cipher.v1";
pub const OBJECT_CHUNK_ID: &str = "ramflux.object_chunk_id.v1";
pub const OBJECT_MANIFEST: &str = "ramflux.object_manifest.v1";
pub const OBJECT_CHUNK_REQUEST: &str = "ramflux.object_chunk_request.v1";
pub const SIGNED_REQUEST: &str = "ramflux.signed_request.v1";
pub const DEVICE_PROOF: &str = "ramflux.device_proof.v1";
pub const HOME_NODE_MIGRATION_PROOF: &str = "ramflux.home_node_migration_proof.v1";
pub const IDENTITY_DELETION_PROOF: &str = "ramflux.identity_deletion_proof.v1";
pub const IDENTITY_DELETION_PROOF_DELETED_METADATA_LEAF: &str =
    "ramflux.identity_deletion_proof.deleted_metadata_leaf.v1";
pub const IDENTITY_DELETION_PROOF_DELETED_METADATA_PARENT: &str =
    "ramflux.identity_deletion_proof.deleted_metadata_parent.v1";
pub const IDENTITY_DELETION_PROOF_DELETED_METADATA_EMPTY: &str =
    "ramflux.identity_deletion_proof.deleted_metadata_empty.v1";
pub const IDENTITY_DELETION_PROOF_RETAINED_SUMMARY: &str =
    "ramflux.identity_deletion_proof.retained_summary.v1";
pub const IDENTITY_DELETION_PROOF_TOMBSTONE: &str = "ramflux.identity_deletion_proof.tombstone.v1";
pub const ACK: &str = "ramflux.ack.v1";
pub const NACK: &str = "ramflux.nack.v1";
pub const CURSOR: &str = "ramflux.cursor.v1";
pub const IDENTITY_EVENT: &str = "ramflux.identity_event.v1";
pub const BRANCH_PROOF_V2: &str = "ramflux.branch_proof.v2";
pub const IDENTITY_PROFILE: &str = "ramflux.identity.profile.v1";
pub const SIGNED_DEVICE_SET_V2: &str = "ramflux.identity.signed_device_set.v2";
pub const SIGNED_DEVICE_SET: &str = "ramflux.identity.signed_device_set.v1";
pub const DEVICE_SIGNING_KEY_COMMITMENT: &str = "ramflux.identity.device_signing_key.v1";
pub const DEVICE_AGREEMENT_KEY_COMMITMENT: &str = "ramflux.identity.device_agreement_key.v1";
pub const BRANCH_PROOF: &str = "ramflux.branch_proof.v1";
pub const FRIEND_EVENT: &str = "ramflux.friend_event.v1";
pub const CONVERSATION_EVENT: &str = "ramflux.conversation_event.v1";
pub const MESSAGE_EVENT: &str = "ramflux.message_event.v1";
pub const NOTIFICATION_WAKE: &str = "ramflux.notification_wake.v1";
/// Ed25519 transcript domain for a `WakeV2` body. The NUL separator is added at signing time.
pub const NOTIFICATION_WAKE_V2: &str = "ramflux.notification.wake.v2";
/// Ed25519 transcript domain for a `CallIntentV1` body. The NUL separator is added at signing time.
pub const NOTIFICATION_CALL_INTENT_V1: &str = "ramflux.notification.call_intent.v1";
/// Domain label hashed, with a trailing NUL, into a call-intent digest. It is not an Ed25519 domain.
pub const NOTIFICATION_CALL_INTENT_DIGEST_V1: &str = "ramflux.notification.call_intent_digest.v1";
/// HMAC domain for the per-device message collapse pseudonym.
pub const NOTIFICATION_DEVICE_COLLAPSE_V1: &str = "ramflux.notification.device_collapse.v1";
pub const MCP_GRANT: &str = "ramflux.mcp_grant.v1";
pub const BOT_MANIFEST: &str = "ramflux.bot_manifest.v1";
pub const BOT_EVENT: &str = "ramflux.bot_event.v1";
pub const BOT_INSTALL_GRANT: &str = "ramflux.bot_install_grant.v1";
pub const A2I_CONTROL: &str = "ramflux.a2i_control.v1";
pub const A2UI_SURFACE_HASH: &str = "ramflux.a2ui.surface_hash.v2";
pub const A2UI_FINAL_TEXT: &str = "ramflux.a2ui.final_text.v2";
pub const SURFACE_RPC_REQUEST: &str = "ramflux.surface.rpc_request.v1";
pub const A2UI_ACTION_ARGS: &str = "ramflux.a2ui.action_args.v2";
pub const SURFACE_CARRIER: &str = "ramflux.surface.carrier.v3";
pub const PUSH_ALIAS: &str = "ramflux.push_alias.v1";
pub const FEDERATION_HANDSHAKE: &str = "ramflux.federation_handshake.v1";
pub const X3DH_PREKEY_BUNDLE: &str = "ramflux.x3dh.prekey_bundle.v1";
pub const X3DH_INITIAL_SECRET: &str = "ramflux.x3dh.initial_secret.v1";
pub const DM_RATCHET_ROOT: &str = "ramflux.dm_ratchet.root.v1";
pub const DM_RATCHET_CHAIN: &str = "ramflux.dm_ratchet.chain.v1";
pub const DM_RATCHET_MESSAGE: &str = "ramflux.dm_ratchet.message.v1";
pub const DM_RATCHET_HEADER: &str = "ramflux.dm_ratchet.header.v1";
pub const DM_RATCHET_SKIPPED_KEY: &str = "ramflux.dm_ratchet.skipped_key.v1";
pub const COMMITTING_AEAD: &str = "ramflux.committing_aead.v1";
pub const COMMITTING_AEAD_HEADER: &str = "ramflux.committing_aead.header.v1";
pub const COMMITTING_AEAD_AD: &str = "ramflux.committing_aead.ad.v1";
pub const FRANKING_OPENING: &str = "ramflux.franking_opening.v1";
pub const FRANKING_NODE_TAG: &str = "ramflux.franking.node_tag.v1";
pub const FRANKING_NODE_TAG_V2: &str = "ramflux.franking.node_tag.v2";
pub const MESSAGE_DELETE_TOMBSTONE: &str = "ramflux.message.delete.tombstone.v1";
pub const MESSAGE_HISTORY_PAGE: &str = "ramflux.message.history_page.v1";
/// Body-free original Message header commitment.
pub const MESSAGE_ORIGINAL_HEADER: &str = "ramflux.message.original_header.v1";
pub const MESSAGE_FRIEND_APPLIED: &str = "ramflux.message.friend.applied.v1";
pub const MESSAGE_ID: &str = "ramflux.message.id.v1";
pub const EDIT_PREVIOUS_CONTENT: &str = "ramflux.message.edit.previous_content.v1";
pub const REPORT_OPENING: &str = "ramflux.message.report_opening.v1";
pub const COLLAPSE_KEY: &str = "ramflux.message.collapse_key.v1";
pub const KEY_VERIFICATION_SAFETY_NUMBER: &str = "ramflux.safety_number.v1";
pub const KEY_VERIFICATION_DEVICE_SET: &str = "ramflux.device_set.v1";
pub const REGISTRATION_POW: &str = "ramflux.registration_pow.v1";
pub const REGISTRATION_TRUST_TIER: &str = "ramflux.registration_trust_tier.v1";

pub const TASK_EVENT: &str = "ramflux.task_event.v1";

// Reserved custody labels do not activate a wire format or verifier.
pub const CUSTODY_MASTER_CERTIFICATE: &str = "ramflux.identity.master_certificate.v1";
pub const SIGNED_DEVICE_SET_V3: &str = "ramflux.identity.signed_device_set.v3";
pub const CUSTODY_BRANCH_CERTIFICATE: &str = "ramflux.identity.branch_certificate.v1";
pub const CUSTODY_MESSAGE_LAYER_DECLARATION: &str = "ramflux.identity.message_layer_declaration.v1";
pub const BRANCH_PROOF_V3: &str = "ramflux.identity.branch_proof.v3";
pub const CUSTODY_DELEGATION: &str = "ramflux.identity.delegation.v1";
pub const CUSTODY_GROUP_DELEGATION: &str = "ramflux.identity.group_delegation.v1";
pub const CUSTODY_ERASURE_ACK: &str = "ramflux.identity.erasure_ack.v1";
pub const CUSTODY_LEGACY_BINDING: &str = "ramflux.identity.legacy_binding.v1";
pub const CONTACT_REQUEST_V2: &str = "ramflux.identity.contact_request.v2";
pub const CUSTODY_RELAY_ACCEPTANCE: &str = "ramflux.identity.relay_acceptance.v1";
pub const CUSTODY_TRANSFER_BINDING: &str = "ramflux.identity.transfer_binding.v1";
pub const CUSTODY_REVOKED_CHECKPOINT: &str = "ramflux.identity.revoked_devices.checkpoint.v1";
pub const CUSTODY_NODE_RECORD: &str = "ramflux.identity.node_record.v1";
pub const CUSTODY_TIME_ATTESTATION: &str = "ramflux.identity.time_attestation.v1";
pub const CUSTODY_MASTER_SEED: &str = "ramflux.identity.master.v1";
pub const CUSTODY_OBJECT_HASH: &str = "ramflux.identity.custody.object_hash.v1";
pub const CUSTODY_SECTION_HASH: &str = "ramflux.identity.custody.section_hash.v1";
pub const CUSTODY_SAFETY_NUMBER: &str = "ramflux.identity.safety_number.v2";
pub const CUSTODY_PAIRING_INVITATION_V2: &str = "ramflux.identity.pairing.invitation.v2";
pub const CUSTODY_PAIRING_CREATE_TICKET_V2: &str = "ramflux.identity.pairing.create_ticket.v2";
pub const CUSTODY_PAIRING_TRANSCRIPT_V2: &str = "ramflux.identity.pairing_transcript.v2";
pub const CUSTODY_PAIRING_CONTEXT_COMMITMENT_V2: &str =
    "ramflux.identity.pairing.context_commitment.v2";
pub const CUSTODY_PAIRING_TRANSCRIPT: &str = "ramflux.identity.pairing_transcript.v1";
pub const CUSTODY_PAIRING_COMMITMENT: &str = "ramflux.identity.pairing.commitment.v1";
pub const CUSTODY_PAIRING_SAS: &str = "ramflux.identity.pairing.sas.v2";
pub const CUSTODY_PAIRING_CONFIRM_INITIATOR: &str = "ramflux.identity.pairing.confirm.initiator.v2";
pub const CUSTODY_PAIRING_CONFIRM_RESPONDER: &str = "ramflux.identity.pairing.confirm.responder.v2";
pub const CUSTODY_PAIRING_CHANNEL_INITIATOR: &str = "ramflux.identity.pairing.channel.initiator.v2";
pub const CUSTODY_PAIRING_CHANNEL_RESPONDER: &str = "ramflux.identity.pairing.channel.responder.v2";
pub const CUSTODY_PAIRING_EMOJI_SUITE: &str = "ramflux.identity.pairing.sas_emoji.v1";
/// HKDF label of the 32-byte hybrid transfer PSK; the same bytes are the `AuthPSK` `psk_id`.
pub const CUSTODY_PAIRING_TRANSFER_PSK: &str = "ramflux.identity.pairing.transfer_psk.v1";
pub const ROOT_PUBLIC_KEY_COMMITMENT_V2: &str = "ramflux.identity.root_public_key.commitment.v2";
pub const CUSTODY_HYBRID_SIG_ED25519: &str = "ramflux.custody.hybrid_sig.ed25519.v1";
pub const CUSTODY_HYBRID_SIG_MLDSA65: &str = "ramflux.custody.hybrid_sig.mldsa65.v1";
pub const CUSTODY_HYBRID_SIG_PK_BIND: &str = "ramflux.custody.hybrid_sig.pk_bind.v1";
pub const CUSTODY_HYBRID_SIG_MSG: &str = "ramflux.custody.hybrid_sig.msg.v1";
pub const CUSTODY_TRANSFER_HPKE_INFO: &str = "ramflux.identity.transfer.hpke_info.v1";
pub const CUSTODY_TRANSFER_AAD: &str = "ramflux.identity.transfer.aad.v1";
pub const CUSTODY_TRANSFER_HPKE: &str = "ramflux.identity.transfer.hpke.v1";
pub const CUSTODY_TRANSFER_PAYLOAD: &str = "ramflux.identity.transfer.payload.v1";
pub const CUSTODY_TRANSFER_HPKE_SUITE: &str = "ramflux.identity.transfer.hpke_suite.v1";
pub const CUSTODY_BRANCH_EXPORTER: &str = "EXPERIMENTAL-ramflux.identity.branch_proof.exporter.v3";
pub const CUSTODY_REVOKED_LIST: &str = "ramflux.identity.revoked_devices.list.v1";
pub const CUSTODY_TIME_PROBE: &str = "ramflux.identity.time_probe.v1";

pub const HOME_PREPARE: &str = "ramflux.identity.home_prepare.v1";
pub const HOME_ROUTE_OFFER: &str = "ramflux.identity.home_route_offer.v1";
pub const HOME_AUTHORIZATION: &str = "ramflux.identity.home_authorization.v1";
pub const HOME_DECLARATION: &str = "ramflux.identity.home_declaration.v1";
pub const HOME_GENESIS: &str = "ramflux.identity.home_genesis.v1";
pub const HOME_CONTROL: &str = "ramflux.identity.home_control.v1";
pub const HOME_RECEIPT: &str = "ramflux.identity.home_receipt.v1";
pub const HOME_COMMIT: &str = "ramflux.identity.home_commit.v1";
pub const HOME_COMMIT_DELIVERY: &str = "ramflux.identity.home_commit_delivery.v1";
pub const HOME_ADMISSION_ATTESTATION: &str = "ramflux.identity.home_admission_attestation.v1";
pub const HOME_NONCOMMIT_FENCE: &str = "ramflux.identity.home_noncommit_fence.v1";
pub const HOME_RECORD_HASH: &str = "ramflux.identity.home_record_hash.v1";
pub const HOME_DELIVERY_MAP: &str = "ramflux.identity.home_delivery_map.v1";

pub const HOME_BACKLOG_MANIFEST: &str = "ramflux.identity.home_backlog_manifest.v1";
pub const HOME_ATTEST_REQUEST: &str = "ramflux.identity.home_attest_request.v1";
pub const HOME_PEER_STATUS: &str = "ramflux.identity.home_peer_status.v1";

pub const HOME_PEER_QUERY: &str = "ramflux.identity.home_peer_query.v1";

/// Native bootstrap domain `ramflux.dm_bootstrap_fs.base.v1`.
pub const DM_FS_V3_BASE: &str = "ramflux.dm_bootstrap_fs.base.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.opk.v1`.
pub const DM_FS_V3_OPK: &str = "ramflux.dm_bootstrap_fs.opk.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.branch_binding.v1`.
pub const DM_FS_V3_BRANCH_BINDING: &str = "ramflux.dm_bootstrap_fs.branch_binding.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.owner_update.v1`.
pub const DM_FS_V3_OWNER_UPDATE: &str = "ramflux.dm_bootstrap_fs.owner_update.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.publication_snapshot.v1`.
pub const DM_FS_V3_PUBLICATION_SNAPSHOT: &str = "ramflux.dm_bootstrap_fs.publication_snapshot.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.public_view.v1`.
pub const DM_FS_V3_PUBLIC_VIEW: &str = "ramflux.dm_bootstrap_fs.public_view.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.lease_intent.v1`.
pub const DM_FS_V3_LEASE_INTENT: &str = "ramflux.dm_bootstrap_fs.lease_intent.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.lease_operation_id.v1`.
pub const DM_FS_V3_LEASE_OPERATION_ID: &str = "ramflux.dm_bootstrap_fs.lease_operation_id.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.lease_result.v1`.
pub const DM_FS_V3_LEASE_RESULT: &str = "ramflux.dm_bootstrap_fs.lease_result.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.owner_status.v1`.
pub const DM_FS_V3_OWNER_STATUS: &str = "ramflux.dm_bootstrap_fs.owner_status.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.request.v1`.
pub const DM_FS_V3_REQUEST: &str = "ramflux.dm_bootstrap_fs.request.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.request_argument.v1`.
pub const DM_FS_V3_REQUEST_ARGUMENT: &str = "ramflux.dm_bootstrap_fs.request_argument.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.base_hash.v1`.
pub const DM_FS_V3_BASE_HASH: &str = "ramflux.dm_bootstrap_fs.base_hash.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.bundle_hash.v1`.
pub const DM_FS_V3_BUNDLE_HASH: &str = "ramflux.dm_bootstrap_fs.bundle_hash.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.header.v1`.
pub const DM_FS_V3_HEADER: &str = "ramflux.dm_bootstrap_fs.header.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.transcript.v1`.
pub const DM_FS_V3_TRANSCRIPT: &str = "ramflux.dm_bootstrap_fs.transcript.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.x3dh_root.v1`.
pub const DM_FS_V3_X3DH_ROOT: &str = "ramflux.dm_bootstrap_fs.x3dh_root.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.frame_lease.v1`.
pub const DM_FS_V3_FRAME_LEASE: &str = "ramflux.dm_bootstrap_fs.frame_lease.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.frame_publish.v1`.
pub const DM_FS_V3_FRAME_PUBLISH: &str = "ramflux.dm_bootstrap_fs.frame_publish.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.frame_status.v1`.
pub const DM_FS_V3_FRAME_STATUS: &str = "ramflux.dm_bootstrap_fs.frame_status.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.frame_result.v1`.
pub const DM_FS_V3_FRAME_RESULT: &str = "ramflux.dm_bootstrap_fs.frame_result.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.retirement_list.v1`.
pub const DM_FS_V3_RETIREMENT_LIST: &str = "ramflux.dm_bootstrap_fs.retirement_list.v1";
/// Native bootstrap domain `ramflux.dm_bootstrap_fs.request_hash.v1`.
pub const DM_FS_V3_REQUEST_HASH: &str = "ramflux.dm_bootstrap_fs.request_hash.v1";

/// MLS leaf certificate tag: the device signing key signs `tag || u16 suite || leaf signature key`.
pub const MLS_LEAF_CERT_V1: &str = "rf-mls-leaf-v1";
/// MLS leaf certificate tag v2: the device signing key signs
/// `tag || u16 suite || leaf signature key || anchor || device_id || u64 device_epoch`.
pub const MLS_LEAF_CERT_V2: &str = "rf-mls-leaf-v2";
/// MLS self-conversation scope tag: `blake3(tag || anchor)` is the self conversation id.
pub const MLS_SELF_SCOPE_V1: &str = "rf-mls-self-scope-v1";
/// MLS group id derivation tag (domain-separates group ids from other hashes).
pub const MLS_GROUP_ID_V1: &str = "rf-mls-group-id-v1";
/// Federation `dm.order` request signature tag.
pub const FEDERATION_DM_ORDER_V1: &str = "ramflux.federation_dm_order.v1";
/// Large-group commit authenticated-data (`rf-lg-aad-v2`) tag.
pub const LG_AAD_V2: &str = "rf-lg-aad-v2";
/// Large-group join (`rf-lg-join-v1`) tag.
pub const LG_JOIN_V1: &str = "rf-lg-join-v1";
/// Large-group commit election (`rf-lg-elect-v1`) rank tag.
pub const LG_ELECT_V1: &str = "rf-lg-elect-v1";
/// Large-group session open (`rf-lg-open-v1`) tag.
pub const LG_OPEN_V1: &str = "rf-lg-open-v1";

pub const ALL: [&str; 181] = [
    EVENT,
    TASK_EVENT,
    ENVELOPE,
    OBJECT,
    CHUNK_PLAIN,
    CHUNK_CIPHER,
    OBJECT_CHUNK_ID,
    OBJECT_MANIFEST,
    OBJECT_CHUNK_REQUEST,
    SIGNED_REQUEST,
    DEVICE_PROOF,
    HOME_NODE_MIGRATION_PROOF,
    IDENTITY_DELETION_PROOF,
    IDENTITY_DELETION_PROOF_DELETED_METADATA_LEAF,
    IDENTITY_DELETION_PROOF_DELETED_METADATA_PARENT,
    IDENTITY_DELETION_PROOF_DELETED_METADATA_EMPTY,
    IDENTITY_DELETION_PROOF_RETAINED_SUMMARY,
    IDENTITY_DELETION_PROOF_TOMBSTONE,
    ACK,
    NACK,
    CURSOR,
    IDENTITY_EVENT,
    BRANCH_PROOF,
    BRANCH_PROOF_V2,
    SIGNED_DEVICE_SET,
    SIGNED_DEVICE_SET_V2,
    IDENTITY_PROFILE,
    DEVICE_SIGNING_KEY_COMMITMENT,
    DEVICE_AGREEMENT_KEY_COMMITMENT,
    FRIEND_EVENT,
    CONVERSATION_EVENT,
    MESSAGE_EVENT,
    NOTIFICATION_WAKE,
    MCP_GRANT,
    BOT_MANIFEST,
    BOT_EVENT,
    BOT_INSTALL_GRANT,
    A2I_CONTROL,
    A2UI_SURFACE_HASH,
    A2UI_ACTION_ARGS,
    SURFACE_RPC_REQUEST,
    A2UI_FINAL_TEXT,
    SURFACE_CARRIER,
    PUSH_ALIAS,
    FEDERATION_HANDSHAKE,
    X3DH_PREKEY_BUNDLE,
    X3DH_INITIAL_SECRET,
    DM_RATCHET_ROOT,
    DM_RATCHET_CHAIN,
    DM_RATCHET_MESSAGE,
    DM_RATCHET_HEADER,
    DM_RATCHET_SKIPPED_KEY,
    COMMITTING_AEAD,
    COMMITTING_AEAD_HEADER,
    COMMITTING_AEAD_AD,
    FRANKING_OPENING,
    FRANKING_NODE_TAG,
    KEY_VERIFICATION_SAFETY_NUMBER,
    KEY_VERIFICATION_DEVICE_SET,
    REGISTRATION_POW,
    REGISTRATION_TRUST_TIER,
    CUSTODY_MASTER_CERTIFICATE,
    SIGNED_DEVICE_SET_V3,
    CUSTODY_BRANCH_CERTIFICATE,
    BRANCH_PROOF_V3,
    CUSTODY_DELEGATION,
    CUSTODY_GROUP_DELEGATION,
    CUSTODY_ERASURE_ACK,
    CUSTODY_LEGACY_BINDING,
    CONTACT_REQUEST_V2,
    CUSTODY_RELAY_ACCEPTANCE,
    CUSTODY_TRANSFER_BINDING,
    CUSTODY_REVOKED_CHECKPOINT,
    CUSTODY_NODE_RECORD,
    CUSTODY_TIME_ATTESTATION,
    CUSTODY_MASTER_SEED,
    CUSTODY_OBJECT_HASH,
    CUSTODY_SECTION_HASH,
    CUSTODY_SAFETY_NUMBER,
    CUSTODY_PAIRING_TRANSCRIPT,
    CUSTODY_PAIRING_COMMITMENT,
    CUSTODY_PAIRING_SAS,
    CUSTODY_PAIRING_CONFIRM_INITIATOR,
    CUSTODY_PAIRING_CONFIRM_RESPONDER,
    CUSTODY_PAIRING_CHANNEL_INITIATOR,
    CUSTODY_PAIRING_CHANNEL_RESPONDER,
    CUSTODY_PAIRING_EMOJI_SUITE,
    CUSTODY_TRANSFER_HPKE_INFO,
    CUSTODY_TRANSFER_AAD,
    CUSTODY_TRANSFER_HPKE,
    CUSTODY_TRANSFER_PAYLOAD,
    CUSTODY_TRANSFER_HPKE_SUITE,
    CUSTODY_BRANCH_EXPORTER,
    CUSTODY_REVOKED_LIST,
    CUSTODY_TIME_PROBE,
    HOME_PREPARE,
    HOME_ROUTE_OFFER,
    HOME_AUTHORIZATION,
    HOME_GENESIS,
    HOME_DECLARATION,
    HOME_CONTROL,
    HOME_RECEIPT,
    HOME_COMMIT,
    HOME_COMMIT_DELIVERY,
    HOME_ADMISSION_ATTESTATION,
    HOME_NONCOMMIT_FENCE,
    HOME_RECORD_HASH,
    HOME_DELIVERY_MAP,
    HOME_BACKLOG_MANIFEST,
    HOME_ATTEST_REQUEST,
    HOME_PEER_STATUS,
    HOME_PEER_QUERY,
    DM_FS_V3_BASE,
    DM_FS_V3_OPK,
    DM_FS_V3_BRANCH_BINDING,
    DM_FS_V3_OWNER_UPDATE,
    DM_FS_V3_PUBLICATION_SNAPSHOT,
    DM_FS_V3_PUBLIC_VIEW,
    DM_FS_V3_LEASE_INTENT,
    DM_FS_V3_LEASE_OPERATION_ID,
    DM_FS_V3_LEASE_RESULT,
    DM_FS_V3_OWNER_STATUS,
    DM_FS_V3_REQUEST,
    DM_FS_V3_REQUEST_ARGUMENT,
    DM_FS_V3_BASE_HASH,
    DM_FS_V3_BUNDLE_HASH,
    DM_FS_V3_HEADER,
    DM_FS_V3_TRANSCRIPT,
    DM_FS_V3_X3DH_ROOT,
    DM_FS_V3_FRAME_LEASE,
    DM_FS_V3_FRAME_PUBLISH,
    DM_FS_V3_FRAME_STATUS,
    DM_FS_V3_FRAME_RESULT,
    DM_FS_V3_RETIREMENT_LIST,
    DM_FS_V3_REQUEST_HASH,
    USERNAME_BINDING,
    IDENTITY_PROFILE_V2,
    USERNAME_OPERATION,
    USERNAME_OPERATION_HASH,
    USERNAME_CHECKPOINT,
    USERNAME_PROFILE_HASH,
    USERNAME_BINDING_HASH,
    USERNAME_RECEIPT,
    USERNAME_RESOLVE,
    AVATAR_CONTENT,
    CUSTODY_PAIRING_TRANSCRIPT_V2,
    CUSTODY_PAIRING_INVITATION_V2,
    CUSTODY_PAIRING_CREATE_TICKET_V2,
    CUSTODY_PAIRING_CONTEXT_COMMITMENT_V2,
    CUSTODY_MESSAGE_LAYER_DECLARATION,
    REPORT_OPENING,
    COLLAPSE_KEY,
    FRANKING_NODE_TAG_V2,
    EDIT_PREVIOUS_CONTENT,
    MESSAGE_ID,
    MESSAGE_ORIGINAL_HEADER,
    MESSAGE_FRIEND_APPLIED,
    MESSAGE_HISTORY_PAGE,
    MESSAGE_DELETE_TOMBSTONE,
    NOTIFICATION_WAKE_V2,
    NOTIFICATION_CALL_INTENT_V1,
    NOTIFICATION_CALL_INTENT_DIGEST_V1,
    NOTIFICATION_DEVICE_COLLAPSE_V1,
    MLS_LEAF_CERT_V1,
    MLS_LEAF_CERT_V2,
    MLS_SELF_SCOPE_V1,
    MLS_GROUP_ID_V1,
    FEDERATION_DM_ORDER_V1,
    LG_AAD_V2,
    LG_JOIN_V1,
    LG_ELECT_V1,
    LG_OPEN_V1,
    CUSTODY_PAIRING_TRANSFER_PSK,
    ROOT_PUBLIC_KEY_COMMITMENT_V2,
    CUSTODY_HYBRID_SIG_ED25519,
    CUSTODY_HYBRID_SIG_MLDSA65,
    CUSTODY_HYBRID_SIG_PK_BIND,
    CUSTODY_HYBRID_SIG_MSG,
    ACCOUNT_DELETE_AUTHORIZATION,
    NODE_ACCOUNT_DELETE_RECEIPT,
    CENTRAL_ACCOUNT_DELETE_RECEIPT,
];

pub const USERNAME_BINDING: &str = "ramflux.identity.username_binding.v1";
pub const IDENTITY_PROFILE_V2: &str = "ramflux.identity.profile.v2";
pub const USERNAME_OPERATION: &str = "ramflux.identity.username_operation.v1";
pub const USERNAME_OPERATION_HASH: &str = "ramflux.identity.username_operation_hash.v1";
pub const USERNAME_CHECKPOINT: &str = "ramflux.identity.username_checkpoint.v1";
pub const USERNAME_PROFILE_HASH: &str = "ramflux.identity.username_profile_hash.v1";
pub const USERNAME_BINDING_HASH: &str = "ramflux.identity.username_binding_hash.v1";
pub const USERNAME_RECEIPT: &str = "ramflux.identity.username_receipt.v1";
pub const USERNAME_RESOLVE: &str = "ramflux.identity.username_resolve.v1";
pub const AVATAR_CONTENT: &str = "ramflux.identity.avatar_content.v1";

/// Signed public agent metadata, independent of native identity profiles.
pub const AGENT_PROFILE: &str = "ramflux.agent.profile.v1";
/// Complete signed agent metadata envelope digest.
pub const AGENT_PROFILE_HASH: &str = "ramflux.agent.profile.hash.v1";

/// Dual-signed mobile-only self-service account deletion authorization.
pub const ACCOUNT_DELETE_AUTHORIZATION: &str = "ramflux.account_delete.authorization.v1";
/// Home node Ed25519 receipt confirming local 7-service account tombstone and wipe.
pub const NODE_ACCOUNT_DELETE_RECEIPT: &str = "ramflux.node.account_delete_receipt.v1";
/// Central username directory Ed25519 receipt confirming username vacation and root tombstone.
pub const CENTRAL_ACCOUNT_DELETE_RECEIPT: &str = "ramflux.identity.account_delete_receipt.v1";

#[cfg(test)]
mod tests {
    #[test]
    fn registered_domains_are_unique_and_include_a2ui_arguments() {
        let unique = super::ALL.into_iter().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(unique.len(), super::ALL.len());
        assert!(unique.contains(super::A2UI_ACTION_ARGS));
        assert_eq!(super::A2UI_ACTION_ARGS, "ramflux.a2ui.action_args.v2");
        assert!(unique.contains(super::REPORT_OPENING));
        assert!(unique.contains(super::COLLAPSE_KEY));
        assert!(unique.contains(super::FRANKING_NODE_TAG_V2));
        assert_eq!(super::REPORT_OPENING, "ramflux.message.report_opening.v1");
        assert_eq!(super::COLLAPSE_KEY, "ramflux.message.collapse_key.v1");
        assert_eq!(super::FRANKING_NODE_TAG_V2, "ramflux.franking.node_tag.v2");
    }
    #[test]
    fn registered_domains_are_prefix_free_and_custody_labels_share_the_identity_namespace() {
        for (index, left) in super::ALL.iter().enumerate() {
            assert!(!left.as_bytes().contains(&0), "domain contains a frame separator");
            for right in &super::ALL[index + 1..] {
                assert!(
                    !left.starts_with(right) && !right.starts_with(left),
                    "ambiguous domains: {left} / {right}"
                );
            }
        }
        for label in &super::ALL[61..112] {
            assert!(
                label.starts_with("ramflux.identity.") || *label == super::CUSTODY_BRANCH_EXPORTER
            );
        }
        assert_eq!(super::ALL[112..135].len(), 23);
        for label in &super::ALL[112..135] {
            assert!(label.starts_with("ramflux.dm_bootstrap_fs."));
        }
        assert_eq!(super::ALL[135..150].len(), 15);
        for label in &super::ALL[135..150] {
            assert!(label.starts_with("ramflux.identity."));
        }
        assert_eq!(super::ALL[150..159].len(), 9);
        for label in [
            super::MESSAGE_ID,
            super::MESSAGE_FRIEND_APPLIED,
            super::MESSAGE_DELETE_TOMBSTONE,
            super::MESSAGE_HISTORY_PAGE,
            super::MESSAGE_ORIGINAL_HEADER,
        ] {
            assert!(super::ALL[150..159].contains(&label));
        }
        assert!(super::ALL[150..159].contains(&super::REPORT_OPENING));
        assert!(super::ALL[150..159].contains(&super::COLLAPSE_KEY));
        assert!(super::ALL[150..159].contains(&super::FRANKING_NODE_TAG_V2));
        assert_eq!(super::ALL[159..163].len(), 4);
        for label in &super::ALL[159..163] {
            assert!(label.starts_with("ramflux.notification."));
        }
        assert!(super::ALL.contains(&super::NOTIFICATION_WAKE_V2));
        assert!(super::ALL.contains(&super::NOTIFICATION_CALL_INTENT_V1));
        assert!(super::ALL.contains(&super::NOTIFICATION_CALL_INTENT_DIGEST_V1));
        assert!(super::ALL.contains(&super::NOTIFICATION_DEVICE_COLLAPSE_V1));
        assert_eq!(
            super::CUSTODY_BRANCH_EXPORTER,
            "EXPERIMENTAL-ramflux.identity.branch_proof.exporter.v3"
        );
        assert_eq!(super::CUSTODY_PAIRING_TRANSCRIPT, "ramflux.identity.pairing_transcript.v1");
    }
}
