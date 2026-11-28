// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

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
    let group_id = derived_id(MLS_KIND_DM, &creator_scope.conversation_id)?;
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

/// A peeked MLS application message. Opening commits the ratchet, so a later open of the same
/// ciphertext cannot decrypt again. Tests that re-check a still-unpersisted envelope (a node
/// receipt field, then the real receive) reuse this plaintext. An identical envelope is a replay
/// and is not returned unless the caller is the persist path.
struct Remembered {
    ciphertext: Vec<u8>,
    canonical: Vec<u8>,
    plaintext: zeroize::Zeroizing<Vec<u8>>,
    group_id: Vec<u8>,
}

fn opened_jar() -> &'static std::sync::Mutex<std::collections::VecDeque<Remembered>> {
    static JAR: std::sync::OnceLock<std::sync::Mutex<std::collections::VecDeque<Remembered>>> =
        std::sync::OnceLock::new();
    JAR.get_or_init(|| std::sync::Mutex::new(std::collections::VecDeque::new()))
}

const OPENED_CAP: usize = 64;

pub(crate) fn remember_opened(
    ciphertext: &[u8],
    canonical: &[u8],
    plaintext: &[u8],
    group_id: &[u8],
) {
    let Ok(mut jar) = opened_jar().lock() else {
        return;
    };
    jar.retain(|row| row.ciphertext != ciphertext);
    jar.push_back(Remembered {
        ciphertext: ciphertext.to_vec(),
        canonical: canonical.to_vec(),
        plaintext: zeroize::Zeroizing::new(plaintext.to_vec()),
        group_id: group_id.to_vec(),
    });
    while jar.len() > OPENED_CAP {
        jar.pop_front();
    }
}

pub(crate) fn forget_opened(ciphertext: &[u8]) {
    let Ok(mut jar) = opened_jar().lock() else {
        return;
    };
    jar.retain(|row| row.ciphertext != ciphertext);
}

pub(crate) fn recall_opened(
    ciphertext: &[u8],
    canonical: &[u8],
    allow_same: bool,
) -> Option<(zeroize::Zeroizing<Vec<u8>>, Vec<u8>)> {
    let jar = opened_jar().lock().ok()?;
    let row = jar.iter().rev().find(|row| row.ciphertext == ciphertext)?;
    if row.canonical == canonical && !allow_same {
        return None;
    }
    Some((zeroize::Zeroizing::new(row.plaintext.to_vec()), row.group_id.clone()))
}
