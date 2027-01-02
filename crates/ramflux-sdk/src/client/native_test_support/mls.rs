// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The one shared MLS fixture. A DM or self group is created locally, merged, and recorded in
//! `ConvStore`, so the routed facade can seal and open without an orderer. G8 adds the tier-1000
//! group fixture in this file.

use ramflux_mls::{
    ExpectedPrincipals, GroupKind, Mls, MlsError, MlsKv, MlsKvError, RfConversation,
};
use ramflux_protocol::message::dm_scope::{self, MLS_KIND_DM, MLS_KIND_SELF};

use crate::mls::order::{ConvState, ConvStore, Scope};
use crate::mls::{MlsRuntime, init_process_crypto};
use crate::{RamfluxClient, SdkError};

const GROUP_NONCE_BYTES: usize = 16;
const COLLAPSE_EXPORT_LABEL: &str = "rf-collapse-v1";

/// Install the DM group of `a` and `b` when both are custody-native accounts, or the self group
/// when they are the same anchor. A live group already stored for both sides is reused.
///
/// Callers persist each peer's custody directory first (`accept_peer` or `trust`). `now` is
/// stored on the conversation row. It does not decide whether a commit or Welcome is valid.
/// `ramflux-mls` still reads the clock while minting a `KeyPackage` and creating the group.
///
/// # Errors
/// No MLS device identity, a missing directory head, a group that exists on only one side, an MLS
/// policy or storage failure, or a failed random draw.
pub(crate) fn ensure_dm(
    a: &RamfluxClient,
    b: &RamfluxClient,
    now: u64,
) -> Result<[u8; 32], SdkError> {
    init_process_crypto()?;
    if a.mls_device_identity()?.is_none() || b.mls_device_identity()?.is_none() {
        return Err(no_identity());
    }
    let anchor_a = a.own_account_anchor()?;
    let anchor_b = b.own_account_anchor()?;
    if anchor_a == anchor_b {
        return ensure_own_devices(a, b, &anchor_a, now);
    }
    ensure_pair(a, b, &anchor_a, &anchor_b, now)
}

/// Create an already-established fixture conversation with every peer device in ONE Add.
/// Existing members must not miss later fixture-only commits. Cold-bootstrap cases do not call this.
#[cfg(test)]
pub(crate) fn ensure_dm_cohort(
    creator: &RamfluxClient,
    peers: &[&RamfluxClient],
) -> Result<(), SdkError> {
    if peers.is_empty() || peers.len() > 8 {
        return Err(SdkError::LocalBus("test: DM cohort must contain one to eight devices".into()));
    }
    init_process_crypto()?;
    let own = creator.own_account_anchor()?;
    let roots = peers
        .iter()
        .map(|peer| peer.own_account_anchor())
        .collect::<Result<std::collections::BTreeSet<_>, _>>()?;
    let mut others = roots.iter().filter(|anchor| **anchor != own);
    let remote = others.next().ok_or_else(no_identity)?.clone();
    if others.next().is_some() {
        return Err(SdkError::LocalBus("test: DM cohort crosses more than two accounts".into()));
    }
    let scope = Scope::dm(&own, &remote)?;
    let peer_scope = Scope::dm(&remote, &own)?;
    if live_group(creator, &scope)?.is_some() {
        return Err(SdkError::LocalBus(
            "test: a DM cohort must be installed before any pair group".into(),
        ));
    }
    let mut runtimes = Vec::with_capacity(peers.len());
    let mut packages = Vec::with_capacity(peers.len());
    for peer in peers {
        if live_group(peer, &peer_scope)?.is_some() {
            return Err(SdkError::LocalBus("test: a cohort peer already has a DM group".into()));
        }
        let peer_root = peer.own_account_anchor()?;
        let opposite = if peer_root == own { &remote } else { &own };
        let runtime = MlsRuntime::open_for(peer, &[opposite])?;
        packages.push(
            runtime
                .mls()
                .key_package(GroupKind::Dm, false)?
                .commit_plain()
                .map_err(kv_error)?
                .bytes,
        );
        runtimes.push(runtime);
    }
    let runtime = MlsRuntime::open_for(creator, &[&remote])?;
    let group = derived_id(MLS_KIND_DM, &scope.conversation_id)?;
    let binding = RfConversation::dm(&own, &remote)?;
    runtime
        .mls()
        .create_with(GroupKind::Dm, None, Some(&binding), Some(group))?
        .commit_plain()
        .map_err(kv_error)?;
    let added = runtime.mls().add(&group, &packages)?.commit_plain().map_err(kv_error)?;
    runtime.mls().merge_own(&group)?.commit_plain().map_err(kv_error)?;
    let expected = ExpectedPrincipals::dm(&remote, &own)?;
    for peer in &runtimes {
        join_welcome(peer.mls(), &added.welcome, &expected)?;
        sync_generation(runtime.mls(), peer.mls(), &group)?;
        record(peer, &peer_scope, &group, 0)?;
    }
    record(&runtime, &scope, &group, 0)?;
    Ok(())
}

/// Add late own siblings to an existing DM, delivering the real commit to its peer.
#[cfg(test)]
pub(crate) fn add_dm_cohort(
    creator: &RamfluxClient,
    peers: &[&RamfluxClient],
    joiners: &[&RamfluxClient],
) -> Result<(), SdkError> {
    if peers.is_empty() || peers.len() > 8 || joiners.is_empty() || joiners.len() > 8 {
        return Err(SdkError::LocalBus(
            "test: late cohort requires one to eight existing and joining devices".into(),
        ));
    }
    let own = creator.own_account_anchor()?;
    let remote = peers.first().ok_or_else(no_identity)?.own_account_anchor()?;
    let scope = Scope::dm(&own, &remote)?;
    let group = live_group(creator, &scope)?.ok_or_else(no_identity)?;
    let peer_scope = Scope::dm(&remote, &own)?;
    let mut runtimes = Vec::with_capacity(joiners.len());
    let mut packages = Vec::with_capacity(joiners.len());
    for joiner in joiners {
        if joiner.own_account_anchor()? != own || live_group(joiner, &scope)?.is_some() {
            return Err(SdkError::LocalBus(
                "test: late sibling must have no existing DM group".into(),
            ));
        }
        let runtime = MlsRuntime::open_for(joiner, &[&remote])?;
        packages.push(
            runtime
                .mls()
                .key_package(GroupKind::Dm, false)?
                .commit_plain()
                .map_err(kv_error)?
                .bytes,
        );
        runtimes.push(runtime);
    }
    let source = MlsRuntime::open_for(creator, &[&remote])?;
    let mut existing = Vec::with_capacity(peers.len());
    for peer in peers {
        if peer.own_account_anchor()? != remote || live_group(peer, &peer_scope)? != Some(group) {
            return Err(SdkError::LocalBus("test: existing DM peer has a different group".into()));
        }
        let runtime = MlsRuntime::open_for(peer, &[&own])?;
        if source.mls().status(&group)?.epoch != runtime.mls().status(&group)?.epoch {
            return Err(SdkError::LocalBus("test: existing DM members must share an epoch".into()));
        }
        existing.push(runtime);
    }
    let added = source.mls().add(&group, &packages)?.commit_plain().map_err(kv_error)?;
    source.mls().merge_own(&group)?.commit_plain().map_err(kv_error)?;
    for peer in &existing {
        let accepted = peer.mls().receive(&added.commit)?.commit_plain().map_err(kv_error)?;
        if !matches!(accepted, ramflux_mls::ReceivedMessage::Commit { .. }) {
            return Err(SdkError::LocalBus("test: peer did not apply the late Add commit".into()));
        }
    }
    let expected = ExpectedPrincipals::dm(&own, &remote)?;
    for runtime in &runtimes {
        join_welcome(runtime.mls(), &added.welcome, &expected)?;
        sync_generation(source.mls(), runtime.mls(), &group)?;
        record(runtime, &scope, &group, 0)?;
    }
    for peer in existing {
        sync_generation(source.mls(), peer.mls(), &group)?;
    }
    Ok(())
}

/// `ensure_dm` for a pair install that may still be a non-custody fixture, or may not have the
/// peer directory yet. A later seal calls [`ensure_dm`] again after the directory is stored.
///
/// # Errors
/// MLS failures other than a missing device identity or a missing directory head.
pub(crate) fn install_dm(a: &RamfluxClient, b: &RamfluxClient) -> Result<(), SdkError> {
    if a.mls_device_identity()?.is_none() || b.mls_device_identity()?.is_none() {
        return Ok(());
    }
    match ensure_dm(a, b, 0) {
        Ok(_) => Ok(()),
        Err(SdkError::Mls { code, .. })
            if code == "authority_needed" || code == "credential_rejected" =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

fn ensure_own_devices(
    a: &RamfluxClient,
    b: &RamfluxClient,
    anchor: &str,
    now: u64,
) -> Result<[u8; 32], SdkError> {
    if a.owned_device_identity()?.storage_key() == b.owned_device_identity()?.storage_key() {
        return ensure_self(a, anchor, now);
    }
    let scope = Scope::own(anchor);
    match (live_group(a, &scope)?, live_group(b, &scope)?) {
        (Some(left), Some(right)) if left == right => return Ok(left),
        (None, None) => {}
        (Some(group_id), None) => return join_own_member(a, b, anchor, group_id, now),
        _ => {
            return Err(SdkError::Mls {
                code: "internal",
                detail: "the fixture own group is only on one side".to_owned(),
            });
        }
    }
    let joiner_runtime = MlsRuntime::open_for(b, &[])?;
    let package = joiner_runtime
        .mls()
        .key_package(GroupKind::Own, false)?
        .commit_plain()
        .map_err(kv_error)?;
    let creator_runtime = MlsRuntime::open_for(a, &[])?;
    let group_id = derived_id(MLS_KIND_SELF, &scope.conversation_id)?;
    let binding = RfConversation::own(anchor);
    let welcome = match stage_add(
        creator_runtime.mls(),
        GroupKind::Own,
        group_id,
        &binding,
        &package.bytes,
    ) {
        Ok(welcome) => welcome,
        Err(error) => {
            abandon(creator_runtime.mls(), &group_id);
            return Err(error);
        }
    };
    finish_join(creator_runtime.mls(), joiner_runtime.mls(), &group_id, anchor, &welcome)?;
    record(&creator_runtime, &scope, &group_id, now)?;
    record(&joiner_runtime, &scope, &group_id, now)?;
    Ok(group_id)
}

/// Establish all already-enrolled siblings together, or deliver a later real Add to every
/// existing leaf. Sequential pair setup leaves an earlier sibling behind at an old epoch.
#[cfg(test)]
pub(crate) fn ensure_own_cohort(
    creator: &RamfluxClient,
    peers: &[&RamfluxClient],
) -> Result<(), SdkError> {
    if peers.is_empty() || peers.len() > 8 {
        return Err(SdkError::LocalBus("test: own cohort requires one to eight siblings".into()));
    }
    init_process_crypto()?;
    let anchor = creator.own_account_anchor()?;
    let scope = Scope::own(&anchor);
    let group = ensure_self(creator, &anchor, 0)?;
    let source = MlsRuntime::open_for(creator, &[])?;
    let mut existing = Vec::new();
    let mut joining = Vec::new();
    let mut packages = Vec::new();
    let mut devices = std::collections::BTreeSet::from([creator
        .owned_device_identity()?
        .storage_key()
        .to_owned()]);
    for peer in peers {
        if peer.own_account_anchor()? != anchor
            || !devices.insert(peer.owned_device_identity()?.storage_key().to_owned())
        {
            return Err(SdkError::LocalBus(
                "test: own cohort requires distinct own devices".into(),
            ));
        }
        let runtime = MlsRuntime::open_for(peer, &[])?;
        match live_group(peer, &scope)? {
            Some(id) if id == group => {
                if runtime.mls().status(&group)?.epoch != source.mls().status(&group)?.epoch {
                    return Err(SdkError::LocalBus(
                        "test: existing own cohort epochs differ".into(),
                    ));
                }
                existing.push(runtime);
            }
            None => {
                packages.push(
                    runtime
                        .mls()
                        .key_package(GroupKind::Own, false)?
                        .commit_plain()
                        .map_err(kv_error)?
                        .bytes,
                );
                joining.push(runtime);
            }
            _ => return Err(SdkError::LocalBus("test: own cohort groups differ".into())),
        }
    }
    if joining.is_empty() {
        return Ok(());
    }
    let added = source.mls().add(&group, &packages)?.commit_plain().map_err(kv_error)?;
    source.mls().merge_own(&group)?.commit_plain().map_err(kv_error)?;
    for peer in &existing {
        let received = peer.mls().receive(&added.commit)?.commit_plain().map_err(kv_error)?;
        if !matches!(received, ramflux_mls::ReceivedMessage::Commit { .. }) {
            return Err(SdkError::LocalBus("test: own cohort did not apply its Add".into()));
        }
    }
    for peer in &joining {
        join_welcome(peer.mls(), &added.welcome, &ExpectedPrincipals::own(&anchor))?;
        record(peer, &scope, &group, 0)?;
    }
    for peer in existing.iter().chain(&joining) {
        sync_generation(source.mls(), peer.mls(), &group)?;
    }
    Ok(())
}

fn join_dm_member(
    creator: &RamfluxClient,
    joiner: &RamfluxClient,
    anchor_creator: &str,
    anchor_joiner: &str,
    group_id: [u8; 32],
    now: u64,
) -> Result<[u8; 32], SdkError> {
    let joiner_runtime = MlsRuntime::open_for(joiner, &[anchor_creator])?;
    let package =
        joiner_runtime.mls().key_package(GroupKind::Dm, false)?.commit_plain().map_err(kv_error)?;
    let creator_runtime = MlsRuntime::open_for(creator, &[anchor_joiner])?;
    let welcome = admit(creator_runtime.mls(), &group_id, &package.bytes)?;
    let expected = ExpectedPrincipals::dm(anchor_joiner, anchor_creator)?;
    if let Err(error) = join_welcome(joiner_runtime.mls(), &welcome, &expected) {
        abandon(creator_runtime.mls(), &group_id);
        abandon(joiner_runtime.mls(), &group_id);
        return Err(error);
    }
    if let Err(error) = sync_generation(creator_runtime.mls(), joiner_runtime.mls(), &group_id) {
        abandon(creator_runtime.mls(), &group_id);
        abandon(joiner_runtime.mls(), &group_id);
        return Err(error);
    }
    record(&joiner_runtime, &Scope::dm(anchor_joiner, anchor_creator)?, &group_id, now)?;
    Ok(group_id)
}

fn join_own_member(
    creator: &RamfluxClient,
    joiner: &RamfluxClient,
    anchor: &str,
    group_id: [u8; 32],
    now: u64,
) -> Result<[u8; 32], SdkError> {
    let joiner_runtime = MlsRuntime::open_for(joiner, &[])?;
    let package = joiner_runtime
        .mls()
        .key_package(GroupKind::Own, false)?
        .commit_plain()
        .map_err(kv_error)?;
    let creator_runtime = MlsRuntime::open_for(creator, &[])?;
    let welcome = admit(creator_runtime.mls(), &group_id, &package.bytes)?;
    let scope = Scope::own(anchor);
    finish_join(creator_runtime.mls(), joiner_runtime.mls(), &group_id, anchor, &welcome)?;
    record(&creator_runtime, &scope, &group_id, now)?;
    record(&joiner_runtime, &scope, &group_id, now)?;
    Ok(group_id)
}

fn finish_join<K: MlsKv>(
    creator: &Mls<K>,
    joiner: &Mls<K>,
    group_id: &[u8],
    anchor: &str,
    welcome: &[u8],
) -> Result<(), SdkError> {
    let expected = ExpectedPrincipals::own(anchor);
    if let Err(error) = join_welcome(joiner, welcome, &expected) {
        abandon(creator, group_id);
        abandon(joiner, group_id);
        return Err(error);
    }
    if let Err(error) = sync_generation(creator, joiner, group_id) {
        abandon(creator, group_id);
        abandon(joiner, group_id);
        return Err(error);
    }
    Ok(())
}

fn ensure_self(client: &RamfluxClient, anchor: &str, now: u64) -> Result<[u8; 32], SdkError> {
    let scope = Scope::own(anchor);
    if let Some(group_id) = live_group(client, &scope)? {
        return Ok(group_id);
    }
    let runtime = MlsRuntime::open_for(client, &[])?;
    let group_id = derived_id(MLS_KIND_SELF, &scope.conversation_id)?;
    let binding = RfConversation::own(anchor);
    runtime
        .mls()
        .create_with(GroupKind::Own, None, Some(&binding), Some(group_id))?
        .commit_plain()
        .map_err(kv_error)?;
    record(&runtime, &scope, &group_id, now)?;
    Ok(group_id)
}

fn ensure_pair(
    creator: &RamfluxClient,
    joiner: &RamfluxClient,
    anchor_creator: &str,
    anchor_joiner: &str,
    now: u64,
) -> Result<[u8; 32], SdkError> {
    let creator_scope = Scope::dm(anchor_creator, anchor_joiner)?;
    let joiner_scope = Scope::dm(anchor_joiner, anchor_creator)?;
    match (live_group(creator, &creator_scope)?, live_group(joiner, &joiner_scope)?) {
        (Some(left), Some(right)) if left == right => return Ok(left),
        (None, None) => {}
        (Some(group_id), None) => {
            return join_dm_member(creator, joiner, anchor_creator, anchor_joiner, group_id, now);
        }
        (None, Some(existing))
            if crate::bus::dispatch::conversation_security::forgotten_scope_replaceable(
                creator,
                &creator_scope,
                anchor_joiner,
                &existing,
            )? =>
        {
            let joiner_runtime = MlsRuntime::open_for(joiner, &[anchor_creator])?;
            let store = ConvStore::new(joiner_runtime.mls().kv());
            store.remove_scope(joiner_runtime.mls(), &joiner_scope.conversation_id)?;
        }
        _ => {
            return Err(SdkError::Mls {
                code: "internal",
                detail: "the fixture group is only on one side".to_owned(),
            });
        }
    }
    let joiner_runtime = MlsRuntime::open_for(joiner, &[anchor_creator])?;
    let package =
        joiner_runtime.mls().key_package(GroupKind::Dm, false)?.commit_plain().map_err(kv_error)?;
    let creator_runtime = MlsRuntime::open_for(creator, &[anchor_joiner])?;
    let default_group_id = derived_id(MLS_KIND_DM, &creator_scope.conversation_id)?;
    let group_id = if crate::bus::dispatch::conversation_security::forgotten_scope_replaceable(
        creator,
        &creator_scope,
        anchor_joiner,
        &default_group_id,
    )? {
        ramflux_crypto::random_32()?
    } else {
        default_group_id
    };
    let binding = RfConversation::dm(anchor_creator, anchor_joiner)?;
    let welcome =
        match stage_add(creator_runtime.mls(), GroupKind::Dm, group_id, &binding, &package.bytes) {
            Ok(welcome) => welcome,
            Err(error) => {
                abandon(creator_runtime.mls(), &group_id);
                return Err(error);
            }
        };
    let expected = ExpectedPrincipals::dm(anchor_joiner, anchor_creator)?;
    let admitted = match join_welcome(joiner_runtime.mls(), &welcome, &expected) {
        Ok(admitted) => admitted,
        Err(error) => {
            abandon(creator_runtime.mls(), &group_id);
            abandon(joiner_runtime.mls(), &group_id);
            return Err(error);
        }
    };
    let creator_status = creator_runtime.mls().status(&group_id)?;
    if creator_status.epoch != admitted.epoch
        || creator_status.leaves != admitted.leaves
        || creator_status.leaves < 2
    {
        abandon(creator_runtime.mls(), &group_id);
        abandon(joiner_runtime.mls(), &group_id);
        return Err(SdkError::Mls {
            code: "internal",
            detail: format!(
                "fixture group diverged: creator epoch {} leaves {}, joiner epoch {} leaves {}",
                creator_status.epoch, creator_status.leaves, admitted.epoch, admitted.leaves
            ),
        });
    }
    let creator_secret = creator_runtime.mls().export(&group_id, COLLAPSE_EXPORT_LABEL, &[], 32)?;
    let joiner_secret = joiner_runtime.mls().export(&group_id, COLLAPSE_EXPORT_LABEL, &[], 32)?;
    if creator_secret.as_slice() != joiner_secret.as_slice() {
        abandon(creator_runtime.mls(), &group_id);
        abandon(joiner_runtime.mls(), &group_id);
        return Err(SdkError::Mls {
            code: "internal",
            detail: "fixture group epoch secrets differ".to_owned(),
        });
    }
    // A runtime opened later decrypts only after both sides have committed one application
    // message from the runtime that created the group.
    sync_generation(creator_runtime.mls(), joiner_runtime.mls(), &group_id)?;
    record(&creator_runtime, &creator_scope, &group_id, now)?;
    record(&joiner_runtime, &joiner_scope, &group_id, now)?;
    Ok(group_id)
}

fn stage_add<K: MlsKv>(
    mls: &Mls<K>,
    kind: GroupKind,
    group_id: [u8; 32],
    binding: &RfConversation,
    key_package: &[u8],
) -> Result<Vec<u8>, SdkError> {
    mls.create_with(kind, None, Some(binding), Some(group_id))?.commit_plain().map_err(kv_error)?;
    admit(mls, &group_id, key_package)
}

fn admit<K: MlsKv>(mls: &Mls<K>, group_id: &[u8], key_package: &[u8]) -> Result<Vec<u8>, SdkError> {
    let packages = [key_package.to_vec()];
    let added = mls.add(group_id, &packages)?.commit_plain().map_err(kv_error)?;
    mls.merge_own(group_id)?.commit_plain().map_err(kv_error)?;
    Ok(added.welcome)
}

fn join_welcome<K: MlsKv>(
    mls: &Mls<K>,
    welcome: &[u8],
    expected: &ExpectedPrincipals,
) -> Result<ramflux_mls::JoinOutput, SdkError> {
    mls.join_expecting(welcome, expected)?.commit_plain().map_err(kv_error)
}

fn sync_generation<K: MlsKv>(
    creator: &Mls<K>,
    joiner: &Mls<K>,
    group_id: &[u8],
) -> Result<(), SdkError> {
    let sent = creator.send(group_id, b"fixture-sync", &[])?.commit_plain().map_err(kv_error)?;
    let received = joiner.receive(&sent.message)?.commit_plain().map_err(kv_error)?;
    let ramflux_mls::ReceivedMessage::Application { plaintext, .. } = received else {
        return Err(SdkError::Mls {
            code: "internal",
            detail: "fixture sync did not open an application message".to_owned(),
        });
    };
    if plaintext.as_slice() != b"fixture-sync" {
        return Err(SdkError::Mls {
            code: "internal",
            detail: "fixture sync plaintext mismatch".to_owned(),
        });
    }
    Ok(())
}

fn derived_id(kind: u8, scope_id: &[u8]) -> Result<[u8; 32], SdkError> {
    let mut nonce = [0_u8; GROUP_NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|_| SdkError::Mls {
        code: "rng_unavailable",
        detail: "the random source failed".to_owned(),
    })?;
    Ok(dm_scope::mls_group_id(kind, scope_id, &nonce))
}

fn record(runtime: &MlsRuntime, scope: &Scope, group_id: &[u8], now: u64) -> Result<(), SdkError> {
    let store = ConvStore::new(runtime.mls().kv());
    if store.get(&scope.conversation_id)?.is_some() {
        return Ok(());
    }
    store.put(&scope.conversation_id, &ConvState::new(group_id.to_vec(), 0, now))
}

fn live_group(client: &RamfluxClient, scope: &Scope) -> Result<Option<[u8; 32]>, SdkError> {
    let runtime = MlsRuntime::open_for(client, &[])?;
    let Some(state) = ConvStore::new(runtime.mls().kv()).get(&scope.conversation_id)? else {
        return Ok(None);
    };
    if state.removed {
        return Ok(None);
    }
    let group_id = <[u8; 32]>::try_from(state.group_id.as_slice()).map_err(|_| SdkError::Mls {
        code: "internal",
        detail: "a stored group id is not 32 bytes".to_owned(),
    })?;
    Ok(Some(group_id))
}

fn abandon<K: MlsKv>(mls: &Mls<K>, group_id: &[u8]) {
    let Ok(staged) = mls.delete_group(group_id) else {
        return;
    };
    let _ = staged.commit_plain();
}

fn kv_error(error: MlsKvError) -> SdkError {
    SdkError::from(MlsError::from(error))
}

fn no_identity() -> SdkError {
    SdkError::Mls { code: "no_group", detail: "the fixture has no MLS device identity".to_owned() }
}

/// Apply the self-group Update that follows a custody-head change in recording fixtures.
///
/// Only the `cfg(test)` build calls this. The `test-support` library build includes this
/// file for `install_dm` and must not keep an unused entry point.
#[cfg(test)]
pub(crate) fn update_self(a: &RamfluxClient, b: &RamfluxClient) -> Result<(), SdkError> {
    let anchor = a.own_account_anchor()?;
    let scope = Scope::own(&anchor);
    let left = MlsRuntime::open_for(a, &[])?;
    let state =
        ConvStore::new(left.mls().kv()).get(&scope.conversation_id)?.ok_or_else(no_identity)?;
    let commit = left.mls().update(&state.group_id)?.commit_plain().map_err(kv_error)?;
    let right = MlsRuntime::open_for(b, &[])?;
    right.mls().receive(&commit.message)?.commit_plain().map_err(kv_error)?;
    left.mls().merge_own(&state.group_id)?.commit_plain().map_err(kv_error)?;
    Ok(())
}
