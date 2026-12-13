// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One account's bounded metadata decoder feeds the shared verified file importer.

use super::codes::{CODE_AUTHORITY_UNAVAILABLE, CODE_LAYOUT_INVALID, CODE_NOT_READY};
use super::group_bundle::{GroupMediaBundle, array};
use super::group_publish::{MetadataBudget, metadata_budget};
use super::import_job::{Opened, SourcePin};
use super::{AuthorityPin, Plane, Refusal};
use crate::mls::group::{GroupEngine, PendingMedia};
use crate::{SdkError, bus::state::LocalBusAccountState};
use std::collections::BTreeSet;
use std::sync::{Mutex, OnceLock};

fn decoders() -> &'static Mutex<BTreeSet<String>> {
    static ACTIVE: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();
    ACTIVE.get_or_init(|| Mutex::new(BTreeSet::new()))
}
struct DecodePermit(String);
impl DecodePermit {
    fn acquire(id: &str) -> Result<Self, Refusal> {
        let mut active = decoders().lock().map_err(|_| Refusal::new(CODE_NOT_READY))?;
        if !active.insert(id.to_owned()) {
            return Err(Refusal::new(CODE_NOT_READY));
        }
        Ok(Self(id.to_owned()))
    }
}
impl Drop for DecodePermit {
    fn drop(&mut self) {
        if let Ok(mut active) = decoders().lock() {
            active.remove(&self.0);
        }
    }
}

struct Decoded {
    bundle: GroupMediaBundle,
    _held: MetadataBudget,
    _decoder: std::sync::Arc<DecodePermit>,
}

pub(crate) async fn hydrate(
    account: &LocalBusAccountState,
    group: &[u8; 32],
    now: u64,
) -> Result<(), SdkError> {
    let _page = super::budget::memory(8 << 20)?;
    require_reader(account, group, now).await?;
    let mut slot = None;
    let runtime = account.client.mls_runtime(&mut slot)?;
    let engine = GroupEngine::new(&account.client, runtime);
    let pending: Vec<PendingMedia> = match engine.pending_media(group) {
        Ok(pending) => pending,
        // Replay can install a Welcome while this hydration turn is awaiting the host.
        // No attachment read is authorized until the complete snapshot arrives.
        Err(SdkError::Mls { code: "policy_not_ready", .. }) => return Ok(()),
        Err(error) => return Err(error),
    };
    hydrate_pending(account, group, pending).await
}

async fn hydrate_pending(
    account: &LocalBusAccountState,
    group: &[u8; 32],
    pending: Vec<PendingMedia>,
) -> Result<(), SdkError> {
    if pending.is_empty() {
        return Ok(());
    }
    let id = account.client.account_db()?.local_account_id.clone();
    let decoder = std::sync::Arc::new(DecodePermit::acquire(&id)?);
    let plane = super::plane_for(account)?;
    let mut first = None;
    for expected in pending {
        if let Err(error) = hydrate_one(account, group, &plane, &expected, &decoder).await {
            if matches!(
                &error,
                SdkError::Mls { code: "not_member" | "group_dissolved" | "rejoin_needed", .. }
            ) {
                return Err(error);
            }
            first.get_or_insert(error);
        }
    }
    first.map_or(Ok(()), Err)
}

async fn hydrate_one(
    account: &LocalBusAccountState,
    group: &[u8; 32],
    plane: &std::sync::Arc<dyn Plane>,
    expected: &PendingMedia,
    decoder: &std::sync::Arc<DecodePermit>,
) -> Result<(), SdkError> {
    require_reader(account, group, now_ms()?).await?;
    {
        let mut slot = None;
        let runtime = account.client.mls_runtime(&mut slot)?;
        GroupEngine::new(&account.client, runtime).note_media_attempt(group, &expected.post_id)?;
    }
    let worker = std::sync::Arc::clone(plane);
    let decoder = std::sync::Arc::clone(decoder);
    let captured = expected.clone();
    let verified = tokio::task::spawn_blocking(move || {
        let held = metadata_budget()?;
        let capability =
            ramflux_protocol::decode_base64url(&captured.locator.bundle.read_capability)
                .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
        let pin = pin_for(worker.as_ref(), &capability)?;
        let source = source_pin(&pin)?;
        let opened = captured.locator.open(&source)?;
        let mut body = zeroize::Zeroizing::new(Vec::new());
        super::import_job::stream_remote(
            worker.as_ref(),
            &opened,
            &mut *body,
            &|| false,
            &super::budget::Meter::default(),
            None,
        )?;
        let bundle = GroupMediaBundle::decode(
            &body,
            &crate::mls::group::b64_id(&captured.group_id),
            &crate::mls::group::b64_id(&captured.post_id),
            captured.epoch,
            captured.locator.count,
        )?;
        let seed = zeroize::Zeroizing::new(array(&captured.locator.bundle.read_secret)?);
        for file in &bundle.files {
            let capability = ramflux_protocol::decode_base64url(&file.read_capability)
                .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
            let pin = pin_for(worker.as_ref(), &capability)?;
            file.bind(&seed, &source_pin(&pin)?)?;
        }
        Ok::<_, Refusal>(Decoded { bundle, _held: held, _decoder: decoder })
    })
    .await
    .map_err(|_| Refusal::new(CODE_AUTHORITY_UNAVAILABLE))??;
    require_reader(account, group, now_ms()?).await?;
    let mut slot = None;
    let runtime = account.client.mls_runtime(&mut slot)?;
    let engine = GroupEngine::new(&account.client, runtime);
    engine.install_media(expected, verified.bundle)?;
    crate::mls::group::journal_events(&account.client, &engine.take_events())?;

    Ok(())
}

pub(crate) async fn open(
    account: &LocalBusAccountState,
    group: &[u8; 32],
    post: &[u8; 16],
    index: u64,
) -> Result<(Opened, u64, u64), SdkError> {
    require_reader(account, group, now_ms()?).await?;
    let mut slot = None;
    let runtime = account.client.mls_runtime(&mut slot)?;
    let pending = GroupEngine::new(&account.client, runtime).pending_media_post(group, post)?;
    hydrate_pending(account, group, pending).await?;
    let _held = metadata_budget()?;
    let mut slot = None;
    let runtime = account.client.mls_runtime(&mut slot)?;
    let (locator, bundle) = GroupEngine::new(&account.client, runtime).media_bundle(group, post)?;
    let file = bundle
        .files
        .get(usize::try_from(index).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?)
        .cloned()
        .ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
    let seed = zeroize::Zeroizing::new(array(&locator.bundle.read_secret)?);
    let plane = super::plane_for(account)?;
    let opened = tokio::task::spawn_blocking(move || {
        let capability = ramflux_protocol::decode_base64url(&file.read_capability)
            .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
        let pin = pin_for(plane.as_ref(), &capability)?;
        let bound = file.bind(&seed, &source_pin(&pin)?)?;
        let length = bound.media.size;
        let expires_at = bound.media.large_manifest.expires_at;
        Ok::<_, Refusal>((Opened::group(bound)?, length, expires_at))
    })
    .await
    .map_err(|_| Refusal::new(CODE_AUTHORITY_UNAVAILABLE))??;
    require_reader(account, group, now_ms()?).await?;
    Ok(opened)
}

pub(crate) async fn require_reader(
    account: &LocalBusAccountState,
    group: &[u8; 32],
    now: u64,
) -> Result<(), SdkError> {
    let mut slot = None;
    let runtime = account.client.mls_runtime(&mut slot)?;
    let engine = GroupEngine::new(&account.client, runtime);
    let result = engine.require_media_reader(group, now).await;
    crate::mls::group::journal_events(&account.client, &engine.take_events())?;
    result
}

pub(super) fn pin_for(plane: &dyn Plane, capability: &[u8]) -> Result<AuthorityPin, Refusal> {
    let grant =
        ramflux_protocol::large_attachment::AttachmentRegistrationReceipt::signed_grant(capability)
            .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    let bytes = plane.reader_authority(capability)?;
    let reply: ramflux_protocol::attachment_wire::AttachmentAuthorityReply =
        ramflux_protocol::parse_i_json(&bytes)
            .map_err(|_| Refusal::new(CODE_AUTHORITY_UNAVAILABLE))?;
    let (source, generation) =
        ramflux_protocol::large_attachment::AttachmentRegistrationReceipt::peek_source(capability)
            .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    if reply.home_node_id != grant.grant().owner.home_node_id
        || reply.source != source
        || reply.generation != generation
    {
        return Err(Refusal::new(CODE_AUTHORITY_UNAVAILABLE));
    }
    Ok(AuthorityPin {
        source,
        generation,
        public_key: array(&reply.signing_public_key)?,
        home: reply.home_node_id,
    })
}

fn source_pin(pin: &AuthorityPin) -> Result<SourcePin<'_>, Refusal> {
    Ok(SourcePin {
        source: &pin.source,
        generation: pin.generation,
        public_key: &pin.public_key,
        now: super::unix_now().map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?,
    })
}
pub(crate) fn message_id(group: &[u8; 32], post: &[u8; 16]) -> String {
    format!("group-media:{}:{}", crate::mls::group::b64_id(group), crate::mls::group::b64_id(post))
}
fn now_ms() -> Result<u64, SdkError> {
    crate::push_keyset::unix_millis_now().ok_or_else(|| Refusal::new(CODE_LAYOUT_INVALID).into())
}
