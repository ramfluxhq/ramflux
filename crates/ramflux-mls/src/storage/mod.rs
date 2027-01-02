// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The openmls `StorageProvider` over [`MlsKv`], with the write overlay in front.
//!
//! Every method maps to a labelled row of `mls_kv`. The labels equal the labels of the reference
//! in-memory storage so exported state stays comparable; own rows use the `rf/` prefix.

pub mod kv;

use openmls_traits::storage::{CURRENT_VERSION, StorageProvider, traits};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use self::kv::{MlsKv, MlsKvError, RowStore, decode, encode};

pub(crate) const LABEL_KEY_PACKAGE: &str = "KeyPackage";
pub(crate) const LABEL_PSK: &str = "Psk";
pub(crate) const LABEL_ENCRYPTION_KEY_PAIR: &str = "EncryptionKeyPair";
pub(crate) const LABEL_SIGNATURE_KEY_PAIR: &str = "SignatureKeyPair";
pub(crate) const LABEL_EPOCH_KEY_PAIRS: &str = "EpochKeyPairs";
pub(crate) const LABEL_TREE: &str = "Tree";
pub(crate) const LABEL_GROUP_CONTEXT: &str = "GroupContext";
pub(crate) const LABEL_INTERIM_TRANSCRIPT_HASH: &str = "InterimTranscriptHash";
pub(crate) const LABEL_CONFIRMATION_TAG: &str = "ConfirmationTag";
pub(crate) const LABEL_JOIN_CONFIG: &str = "MlsGroupJoinConfig";
pub(crate) const LABEL_OWN_LEAF_NODES: &str = "OwnLeafNodes";
pub(crate) const LABEL_GROUP_STATE: &str = "GroupState";
pub(crate) const LABEL_QUEUED_PROPOSAL: &str = "QueuedProposal";
pub(crate) const LABEL_PROPOSAL_QUEUE_REFS: &str = "ProposalQueueRefs";
pub(crate) const LABEL_OWN_LEAF_INDEX: &str = "OwnLeafNodeIndex";
pub(crate) const LABEL_EPOCH_SECRETS: &str = "EpochSecrets";
pub(crate) const LABEL_RESUMPTION_PSK_STORE: &str = "ResumptionPsk";
pub(crate) const LABEL_MESSAGE_SECRETS: &str = "MessageSecrets";

/// Upper bound for list pre-allocation (never sized from stored input).
const MAX_LIST_PREALLOC: usize = 1024;
/// Key of the own-KeyPackage expiry index row.
const OWN_KP_INDEX_KEY: &[u8] = b"index";

/// One own `KeyPackage` in the expiry index.
#[derive(Serialize, Deserialize)]
struct OwnKeyPackageEntry {
    /// Row key of the `KeyPackage` (its serialized hash reference).
    reference_key: Vec<u8>,
    /// Unix seconds after which the `KeyPackage` is deleted.
    not_after: u64,
    /// Public key of the leaf signature key made for this `KeyPackage`. An expired entry deletes
    /// that secret only when no group still uses it (the use count is zero).
    leaf_signature_key: Vec<u8>,
    /// The `KeyPackage` was marked last-resort.
    last_resort: bool,
}

/// openmls storage: overlay in front of an [`MlsKv`] backend.
pub struct MlsStorage<'k, K: MlsKv> {
    rows: RowStore<'k, K>,
}

/// The `mls_kv` row key under which openmls keeps the `MessageSecrets` (message ratchet) of
/// `group_id`: the serialized openmls `GroupId`, exactly as `write_message_secrets` keys it.
/// # Errors
/// Returns an error when the group id does not serialize.
pub fn message_secrets_row_key(group_id: &[u8]) -> Result<Vec<u8>, MlsKvError> {
    key_of(&openmls::group::GroupId::from_slice(group_id))
}

/// Label and row key of the own `EpochKeyPairs` row of a group's epoch and leaf (debug
/// observation of which epochs still hold private keys; the row value is never exposed).
///
/// # Errors
/// Returns an error when the key does not serialize.
#[cfg(feature = "itest-mls-debug")]
pub fn epoch_key_pairs_row(
    group_id: &[u8],
    epoch: u64,
    leaf_index: u32,
) -> Result<(&'static str, Vec<u8>), MlsKvError> {
    let key = epoch_key_pairs_id(
        &openmls::group::GroupId::from_slice(group_id),
        &openmls::prelude::GroupEpoch::from(epoch),
        leaf_index,
    )?;
    Ok((LABEL_EPOCH_KEY_PAIRS, key))
}

fn key_of<V: Serialize + ?Sized>(value: &V) -> Result<Vec<u8>, MlsKvError> {
    Ok(serde_json::to_vec(value)?)
}

fn epoch_key_pairs_id(
    group_id: &impl traits::GroupId<CURRENT_VERSION>,
    epoch: &impl traits::EpochKey<CURRENT_VERSION>,
    leaf_index: u32,
) -> Result<Vec<u8>, MlsKvError> {
    let mut key = key_of(group_id)?;
    key.extend_from_slice(&key_of(epoch)?);
    key.extend_from_slice(&key_of(&leaf_index)?);
    Ok(key)
}

impl<'k, K: MlsKv> MlsStorage<'k, K> {
    /// A storage whose overlay is empty.
    #[must_use]
    pub fn new(kv: &'k K) -> Self {
        Self { rows: RowStore::new(kv) }
    }

    /// The raw row layer (own `rf/` rows, flush).
    #[must_use]
    pub fn rows(&self) -> &RowStore<'k, K> {
        &self.rows
    }

    /// Read an own row.
    ///
    /// # Errors
    /// Backend failure.
    pub fn rf_get(
        &self,
        label: &str,
        key: &[u8],
    ) -> Result<Option<Zeroizing<Vec<u8>>>, MlsKvError> {
        self.rows.get(label, key)
    }

    /// Check whether all 10 mandatory `openmls` rows required by `MlsGroup::load` exist for
    /// `group_id` using key-only existence probes without reading or deserializing group blobs.
    pub(crate) fn has_openmls_group(&self, group_id: &[u8]) -> Result<bool, MlsKvError> {
        let gid_key = key_of(&openmls::group::GroupId::from_slice(group_id))?;
        for label in [
            LABEL_GROUP_STATE,
            LABEL_TREE,
            LABEL_GROUP_CONTEXT,
            LABEL_JOIN_CONFIG,
            LABEL_OWN_LEAF_INDEX,
            LABEL_CONFIRMATION_TAG,
            LABEL_INTERIM_TRANSCRIPT_HASH,
            LABEL_EPOCH_SECRETS,
            LABEL_MESSAGE_SECRETS,
            LABEL_RESUMPTION_PSK_STORE,
        ] {
            if !self.rows.exists(label, &gid_key)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Buffer an own row.
    ///
    /// # Errors
    /// Poisoned overlay.
    pub fn rf_put(&self, label: &str, key: &[u8], value: &[u8]) -> Result<(), MlsKvError> {
        self.rows.put(label, key.to_vec(), Zeroizing::new(value.to_vec()))
    }

    /// Buffer the deletion of an own row.
    ///
    /// # Errors
    /// Poisoned overlay.
    pub fn rf_delete(&self, label: &str, key: &[u8]) -> Result<(), MlsKvError> {
        self.rows.delete(label, key.to_vec())
    }

    /// Record an own `KeyPackage` with its expiry. The entry is not last-resort.
    /// `debug.rs` (feature `itest-mls-debug`) is the only caller.
    #[cfg(feature = "itest-mls-debug")]
    pub(crate) fn own_kp_remember<R: Serialize + ?Sized>(
        &self,
        hash_ref: &R,
        not_after: u64,
        leaf_signature_key: &[u8],
    ) -> Result<(), MlsKvError> {
        self.own_kp_remember_with(hash_ref, not_after, leaf_signature_key, false)
    }

    /// Record an own `KeyPackage` with its expiry and last-resort flag.
    pub(crate) fn own_kp_remember_with<R: Serialize + ?Sized>(
        &self,
        hash_ref: &R,
        not_after: u64,
        leaf_signature_key: &[u8],
        last_resort: bool,
    ) -> Result<(), MlsKvError> {
        let mut entries = self.own_kp_entries()?;
        entries.push(OwnKeyPackageEntry {
            reference_key: key_of(hash_ref)?,
            not_after,
            leaf_signature_key: leaf_signature_key.to_vec(),
            last_resort,
        });
        self.own_kp_store(&entries)
    }

    fn own_kp_forget(&self, reference_key: &[u8]) -> Result<(), MlsKvError> {
        let mut entries = self.own_kp_entries()?;
        let before = entries.len();
        entries.retain(|entry| entry.reference_key != reference_key);
        if entries.len() == before {
            return Ok(());
        }
        self.own_kp_store(&entries)
    }

    /// Delete every own `KeyPackage` whose expiry passed. The leaf signer is deleted only when
    /// no group still uses it and no surviving index entry names it. Returns the count.
    pub(crate) fn own_kp_purge_expired(&self, now: u64) -> Result<usize, MlsKvError> {
        let entries = self.own_kp_entries()?;
        let (expired, live): (Vec<_>, Vec<_>) =
            entries.into_iter().partition(|entry| entry.not_after <= now);
        for entry in &expired {
            self.rows.delete(LABEL_KEY_PACKAGE, entry.reference_key.clone())?;
            let still_named =
                live.iter().any(|kept| kept.leaf_signature_key == entry.leaf_signature_key);
            if !still_named && self.leaf_sig_use_get(&entry.leaf_signature_key)? == 0 {
                self.rows.delete(crate::RF_LABEL_LEAF_SIG, entry.leaf_signature_key.clone())?;
            }
        }
        if !expired.is_empty() {
            self.own_kp_store(&live)?;
        }
        Ok(expired.len())
    }

    /// Groups that still sign with `pk` (absent is zero).
    pub(crate) fn leaf_sig_use_get(&self, pk: &[u8]) -> Result<u32, MlsKvError> {
        let Some(raw) = self.rf_get(crate::RF_LABEL_LEAF_SIG_USE, pk)? else {
            return Ok(0);
        };
        let bytes: [u8; 4] = raw
            .as_slice()
            .try_into()
            .map_err(|_| MlsKvError::Codec("leaf signer use count is not 4 bytes".to_owned()))?;
        Ok(u32::from_be_bytes(bytes))
    }

    /// Count one more group that signs with `pk`.
    pub(crate) fn leaf_sig_use_increment(&self, pk: &[u8]) -> Result<(), MlsKvError> {
        let next = self
            .leaf_sig_use_get(pk)?
            .checked_add(1)
            .ok_or_else(|| MlsKvError::Codec("leaf signer use count overflow".to_owned()))?;
        self.rf_put(crate::RF_LABEL_LEAF_SIG_USE, pk, &next.to_be_bytes())
    }

    /// Count one fewer group that signs with `pk`. At zero the use row is deleted, and the
    /// signer secret is deleted when no own `KeyPackage` still names the key.
    pub(crate) fn leaf_sig_use_release(&self, pk: &[u8]) -> Result<(), MlsKvError> {
        let count = self.leaf_sig_use_get(pk)?;
        if count == 0 {
            return Err(MlsKvError::Codec("leaf signer use count is already zero".to_owned()));
        }
        let next = count - 1;
        if next == 0 {
            self.rf_delete(crate::RF_LABEL_LEAF_SIG_USE, pk)?;
            if !self.own_kp_names(pk)? {
                self.rf_delete(crate::RF_LABEL_LEAF_SIG, pk)?;
            }
        } else {
            self.rf_put(crate::RF_LABEL_LEAF_SIG_USE, pk, &next.to_be_bytes())?;
        }
        Ok(())
    }

    /// True when a new last-resort `KeyPackage` is due. False only when some stored one is
    /// last-resort, younger than half its lifetime, and unused. `now` is supplied by the caller.
    pub(crate) fn own_kp_last_resort_due(&self, now: u64) -> Result<bool, MlsKvError> {
        let horizon = now.saturating_add(crate::KEY_PACKAGE_LIFETIME_SECS / 2);
        for entry in self.own_kp_entries()? {
            if entry.last_resort
                && horizon < entry.not_after
                && self.leaf_sig_use_get(&entry.leaf_signature_key)? == 0
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn own_kp_names(&self, pk: &[u8]) -> Result<bool, MlsKvError> {
        Ok(self.own_kp_entries()?.iter().any(|entry| entry.leaf_signature_key == pk))
    }

    fn own_kp_entries(&self) -> Result<Vec<OwnKeyPackageEntry>, MlsKvError> {
        match self.rows.get(crate::RF_LABEL_OWN_KP, OWN_KP_INDEX_KEY)? {
            Some(raw) => decode(&raw),
            None => Ok(Vec::new()),
        }
    }

    fn own_kp_store(&self, entries: &[OwnKeyPackageEntry]) -> Result<(), MlsKvError> {
        self.rows.put(crate::RF_LABEL_OWN_KP, OWN_KP_INDEX_KEY.to_vec(), encode(entries)?)
    }
}

#[openmls_traits::maybe_async(AFIT)]
impl<K: MlsKv> StorageProvider<CURRENT_VERSION> for MlsStorage<'_, K> {
    type Error = MlsKvError;

    async fn write_mls_join_config<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        config: &MlsGroupJoinConfig,
    ) -> Result<(), Self::Error> {
        self.rows.write_json(LABEL_JOIN_CONFIG, key_of(group_id)?, config)
    }

    async fn write_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        TreeSync: traits::TreeSync<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        tree: &TreeSync,
    ) -> Result<(), Self::Error> {
        self.rows.write(LABEL_TREE, key_of(group_id)?, tree)
    }

    async fn write_interim_transcript_hash<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        interim_transcript_hash: &InterimTranscriptHash,
    ) -> Result<(), Self::Error> {
        self.rows.write(LABEL_INTERIM_TRANSCRIPT_HASH, key_of(group_id)?, interim_transcript_hash)
    }

    async fn write_context<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupContext: traits::GroupContext<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_context: &GroupContext,
    ) -> Result<(), Self::Error> {
        self.rows.write(LABEL_GROUP_CONTEXT, key_of(group_id)?, group_context)
    }

    async fn write_confirmation_tag<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        confirmation_tag: &ConfirmationTag,
    ) -> Result<(), Self::Error> {
        self.rows.write(LABEL_CONFIRMATION_TAG, key_of(group_id)?, confirmation_tag)
    }

    async fn write_message_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        message_secrets: &MessageSecrets,
    ) -> Result<(), Self::Error> {
        self.rows.write(LABEL_MESSAGE_SECRETS, key_of(group_id)?, message_secrets)
    }

    async fn write_resumption_psk_store<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        resumption_psk_store: &ResumptionPskStore,
    ) -> Result<(), Self::Error> {
        self.rows.write(LABEL_RESUMPTION_PSK_STORE, key_of(group_id)?, resumption_psk_store)
    }

    async fn write_own_leaf_index<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        own_leaf_index: &LeafNodeIndex,
    ) -> Result<(), Self::Error> {
        self.rows.write(LABEL_OWN_LEAF_INDEX, key_of(group_id)?, own_leaf_index)
    }

    async fn write_group_epoch_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_epoch_secrets: &GroupEpochSecrets,
    ) -> Result<(), Self::Error> {
        self.rows.write(LABEL_EPOCH_SECRETS, key_of(group_id)?, group_epoch_secrets)
    }

    async fn write_group_state<
        GroupState: traits::GroupState<CURRENT_VERSION>,
        GroupId: traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_state: &GroupState,
    ) -> Result<(), Self::Error> {
        self.rows.write(LABEL_GROUP_STATE, key_of(group_id)?, group_state)
    }

    async fn append_own_leaf_node<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNode: traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        leaf_node: &LeafNode,
    ) -> Result<(), Self::Error> {
        self.rows.append(LABEL_OWN_LEAF_NODES, &key_of(group_id)?, leaf_node)
    }

    async fn queue_proposal<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
        proposal: &QueuedProposal,
    ) -> Result<(), Self::Error> {
        self.rows.write(LABEL_QUEUED_PROPOSAL, key_of(&(group_id, proposal_ref))?, proposal)?;
        self.rows.append(LABEL_PROPOSAL_QUEUE_REFS, &key_of(group_id)?, proposal_ref)
    }

    async fn write_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
        key_pairs: &[HpkeKeyPair],
    ) -> Result<(), Self::Error> {
        self.rows.write(
            LABEL_EPOCH_KEY_PAIRS,
            epoch_key_pairs_id(group_id, epoch, leaf_index)?,
            key_pairs,
        )
    }

    async fn write_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
        signature_key_pair: &SignatureKeyPair,
    ) -> Result<(), Self::Error> {
        self.rows.write(LABEL_SIGNATURE_KEY_PAIR, key_of(public_key)?, signature_key_pair)
    }

    async fn write_encryption_key_pair<
        EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
        key_pair: &HpkeKeyPair,
    ) -> Result<(), Self::Error> {
        self.rows.write(LABEL_ENCRYPTION_KEY_PAIR, key_of(public_key)?, key_pair)
    }

    async fn write_key_package<
        HashReference: traits::HashReference<CURRENT_VERSION>,
        KeyPackage: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &HashReference,
        key_package: &KeyPackage,
    ) -> Result<(), Self::Error> {
        self.rows.write(LABEL_KEY_PACKAGE, key_of(hash_ref)?, key_package)
    }

    async fn write_psk<
        PskId: traits::PskId<CURRENT_VERSION>,
        PskBundle: traits::PskBundle<CURRENT_VERSION>,
    >(
        &self,
        psk_id: &PskId,
        psk: &PskBundle,
    ) -> Result<(), Self::Error> {
        self.rows.write(LABEL_PSK, key_of(psk_id)?, psk)
    }

    async fn mls_group_join_config<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MlsGroupJoinConfig>, Self::Error> {
        self.rows.read_json(LABEL_JOIN_CONFIG, &key_of(group_id)?)
    }

    async fn tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        TreeSync: traits::TreeSync<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<TreeSync>, Self::Error> {
        self.rows.read(LABEL_TREE, &key_of(group_id)?)
    }

    async fn group_context<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupContext: traits::GroupContext<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupContext>, Self::Error> {
        self.rows.read(LABEL_GROUP_CONTEXT, &key_of(group_id)?)
    }

    async fn interim_transcript_hash<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<InterimTranscriptHash>, Self::Error> {
        self.rows.read(LABEL_INTERIM_TRANSCRIPT_HASH, &key_of(group_id)?)
    }

    async fn confirmation_tag<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ConfirmationTag>, Self::Error> {
        self.rows.read(LABEL_CONFIRMATION_TAG, &key_of(group_id)?)
    }

    async fn message_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MessageSecrets>, Self::Error> {
        self.rows.read(LABEL_MESSAGE_SECRETS, &key_of(group_id)?)
    }

    async fn resumption_psk_store<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ResumptionPskStore>, Self::Error> {
        self.rows.read(LABEL_RESUMPTION_PSK_STORE, &key_of(group_id)?)
    }

    async fn own_leaf_index<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<LeafNodeIndex>, Self::Error> {
        self.rows.read(LABEL_OWN_LEAF_INDEX, &key_of(group_id)?)
    }

    async fn group_epoch_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupEpochSecrets>, Self::Error> {
        self.rows.read(LABEL_EPOCH_SECRETS, &key_of(group_id)?)
    }

    async fn group_state<
        GroupState: traits::GroupState<CURRENT_VERSION>,
        GroupId: traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupState>, Self::Error> {
        self.rows.read(LABEL_GROUP_STATE, &key_of(group_id)?)
    }

    async fn own_leaf_nodes<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNode: traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<LeafNode>, Self::Error> {
        self.rows.read_list(LABEL_OWN_LEAF_NODES, &key_of(group_id)?)
    }

    async fn queued_proposal_refs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<ProposalRef>, Self::Error> {
        self.rows.read_list(LABEL_PROPOSAL_QUEUE_REFS, &key_of(group_id)?)
    }

    async fn queued_proposals<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(ProposalRef, QueuedProposal)>, Self::Error> {
        let refs: Vec<ProposalRef> =
            self.rows.read_list(LABEL_PROPOSAL_QUEUE_REFS, &key_of(group_id)?)?;
        let mut proposals = Vec::with_capacity(refs.len().min(MAX_LIST_PREALLOC));
        for proposal_ref in refs {
            let proposal = self
                .rows
                .read(LABEL_QUEUED_PROPOSAL, &key_of(&(group_id, &proposal_ref))?)?
                .ok_or_else(|| MlsKvError::Codec("queued proposal row missing".to_owned()))?;
            proposals.push((proposal_ref, proposal));
        }
        Ok(proposals)
    }

    async fn encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<Vec<HpkeKeyPair>, Self::Error> {
        Ok(self
            .rows
            .read(LABEL_EPOCH_KEY_PAIRS, &epoch_key_pairs_id(group_id, epoch, leaf_index)?)?
            .unwrap_or_default())
    }

    async fn signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<Option<SignatureKeyPair>, Self::Error> {
        self.rows.read(LABEL_SIGNATURE_KEY_PAIR, &key_of(public_key)?)
    }

    async fn encryption_key_pair<
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
        EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<Option<HpkeKeyPair>, Self::Error> {
        self.rows.read(LABEL_ENCRYPTION_KEY_PAIR, &key_of(public_key)?)
    }

    async fn key_package<
        KeyPackageRef: traits::HashReference<CURRENT_VERSION>,
        KeyPackage: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<Option<KeyPackage>, Self::Error> {
        self.rows.read(LABEL_KEY_PACKAGE, &key_of(hash_ref)?)
    }

    async fn psk<
        PskBundle: traits::PskBundle<CURRENT_VERSION>,
        PskId: traits::PskId<CURRENT_VERSION>,
    >(
        &self,
        psk_id: &PskId,
    ) -> Result<Option<PskBundle>, Self::Error> {
        self.rows.read(LABEL_PSK, &key_of(psk_id)?)
    }

    async fn delete_own_leaf_nodes<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.rows.delete(LABEL_OWN_LEAF_NODES, key_of(group_id)?)
    }

    async fn delete_group_config<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.rows.delete(LABEL_JOIN_CONFIG, key_of(group_id)?)
    }

    async fn delete_tree<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.rows.delete(LABEL_TREE, key_of(group_id)?)
    }

    async fn delete_confirmation_tag<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.rows.delete(LABEL_CONFIRMATION_TAG, key_of(group_id)?)
    }

    async fn delete_group_state<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.rows.delete(LABEL_GROUP_STATE, key_of(group_id)?)
    }

    async fn delete_context<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.rows.delete(LABEL_GROUP_CONTEXT, key_of(group_id)?)
    }

    async fn delete_interim_transcript_hash<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.rows.delete(LABEL_INTERIM_TRANSCRIPT_HASH, key_of(group_id)?)
    }

    async fn delete_message_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.rows.delete(LABEL_MESSAGE_SECRETS, key_of(group_id)?)
    }

    async fn delete_all_resumption_psk_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.rows.delete(LABEL_RESUMPTION_PSK_STORE, key_of(group_id)?)
    }

    async fn delete_own_leaf_index<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.rows.delete(LABEL_OWN_LEAF_INDEX, key_of(group_id)?)
    }

    async fn delete_group_epoch_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.rows.delete(LABEL_EPOCH_SECRETS, key_of(group_id)?)
    }

    async fn remove_proposal<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
    ) -> Result<(), Self::Error> {
        self.rows.remove_item(LABEL_PROPOSAL_QUEUE_REFS, &key_of(group_id)?, proposal_ref)?;
        self.rows.delete(LABEL_QUEUED_PROPOSAL, key_of(&(group_id, proposal_ref))?)
    }

    async fn clear_proposal_queue<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        let key = key_of(group_id)?;
        let refs: Vec<ProposalRef> = self.rows.read_list(LABEL_PROPOSAL_QUEUE_REFS, &key)?;
        for proposal_ref in refs {
            self.rows.delete(LABEL_QUEUED_PROPOSAL, key_of(&(group_id, &proposal_ref))?)?;
        }
        self.rows.delete(LABEL_PROPOSAL_QUEUE_REFS, key)
    }

    async fn delete_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<(), Self::Error> {
        self.rows.delete(LABEL_EPOCH_KEY_PAIRS, epoch_key_pairs_id(group_id, epoch, leaf_index)?)
    }

    async fn delete_key_package<KeyPackageRef: traits::HashReference<CURRENT_VERSION>>(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<(), Self::Error> {
        let key = key_of(hash_ref)?;
        self.own_kp_forget(&key)?;
        self.rows.delete(LABEL_KEY_PACKAGE, key)
    }

    async fn delete_psk<PskKey: traits::PskId<CURRENT_VERSION>>(
        &self,
        psk_id: &PskKey,
    ) -> Result<(), Self::Error> {
        self.rows.delete(LABEL_PSK, key_of(psk_id)?)
    }

    async fn delete_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<(), Self::Error> {
        self.rows.delete(LABEL_SIGNATURE_KEY_PAIR, key_of(public_key)?)
    }

    async fn delete_encryption_key_pair<EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>>(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<(), Self::Error> {
        self.rows.delete(LABEL_ENCRYPTION_KEY_PAIR, key_of(public_key)?)
    }
}
