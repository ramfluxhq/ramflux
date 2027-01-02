// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Apply a delivered personal avatar record. Bytes stay hidden until verified.

use serde_json::Value;

use super::state::{self, PeerAvatar};
use crate::RamfluxClient;
use crate::SdkError;

impl RamfluxClient {
    /// Retain one signed personal avatar record from an authenticated control.
    ///
    /// # Errors
    /// Rejects an oversized record or a storage failure. An unverifiable record does not
    /// replace a previously verified cache and is not returned as image bytes.
    pub(crate) fn apply_avatar_author(
        &self,
        entry: &crate::gateway::GatewayInboxEntry,
        author: &ramflux_protocol::message::AvatarAuthor,
    ) -> Result<(), SdkError> {
        if author.signed_record_json.len() > ramflux_protocol::avatar::MAX_SIGNED_RECORD_BYTES {
            return Err(SdkError::InboundRejected("avatar record exceeds its byte cap".into()));
        }
        let value: Value = ramflux_protocol::parse_i_json(&author.signed_record_json)
            .map_err(|_| SdkError::InboundRejected("avatar record is not strict json".into()))?;
        if value.get("body").and_then(|body| body.get("schema")).and_then(Value::as_str)
            == Some(ramflux_protocol::domain::AGENT_PROFILE)
        {
            return self.apply_signed_agent_profile(entry, &author.signed_record_json);
        }
        let Some(owner) =
            value.get("body").and_then(|body| body.get("owner")).and_then(Value::as_str)
        else {
            return Err(SdkError::InboundRejected("avatar record has no owner".into()));
        };
        if owner.is_empty() || owner.len() > 128 || !state::accepted_contact(self, owner)? {
            return Ok(());
        }
        let existing = state::load_peer(self, owner)?;
        let Some(next) = verified_peer(self, owner, &value)? else {
            if existing.is_none() {
                state::save_peer(self, owner, &unavailable())?;
            }
            return Ok(());
        };
        if existing.as_ref().is_some_and(|prior| !replaces(prior, &next)) {
            return Ok(());
        }
        state::save_peer(self, owner, &next)
    }

    fn apply_signed_agent_profile(
        &self,
        entry: &crate::gateway::GatewayInboxEntry,
        bytes: &[u8],
    ) -> Result<(), SdkError> {
        let source = self.authenticated_device_identity(
            crate::client::identity_authority::HeadUse::NewAuthorization,
            entry,
        )?;
        self.apply_signed_agent_profile_from(&source, bytes)
    }

    pub(crate) fn apply_signed_agent_profile_from(
        &self,
        source: &ramflux_crypto::RootQualifiedDeviceRef,
        bytes: &[u8],
    ) -> Result<(), SdkError> {
        if bytes.len() > ramflux_protocol::agent_profile::MAX_AGENT_PROFILE_BYTES {
            return Err(SdkError::InboundRejected("agent profile exceeds its byte cap".into()));
        }
        let envelope = ramflux_protocol::agent_profile::decode_agent_profile(bytes)
            .map_err(|_| SdkError::InboundRejected("agent profile is not canonical".into()))?;
        let own_anchor = self.own_account_anchor()?;
        let sender_anchor = source.root_commitment();
        let authorized_sender = if sender_anchor == envelope.body.agent_anchor {
            envelope.body.custodian_anchor == own_anchor
                || state::accepted_contact(self, &envelope.body.agent_anchor)?
        } else if sender_anchor == envelope.body.custodian_anchor
            && envelope.body.custodian_anchor == own_anchor
        {
            self.require_native_operation(
                source,
                crate::client::identity_authority::NativeOperation::Sync,
            )
            .is_ok()
        } else {
            false
        };
        if !authorized_sender {
            return Ok(());
        }
        let now = crate::custody::network_now()?;
        let Some(agent_authority) =
            self.current_custody_authority(&envelope.body.agent_anchor, now)?
        else {
            return Err(SdkError::InboundPending("agent profile authority pending".into()));
        };
        let Some(human_authority) =
            self.current_custody_authority(&envelope.body.custodian_anchor, now)?
        else {
            return Err(SdkError::InboundPending(
                "agent profile custodian authority pending".into(),
            ));
        };
        let _ = self
            .observe_verified_agent_profile(bytes, &agent_authority, &human_authority, now)
            .map_err(|error| match error {
                SdkError::CustodySetupInvalid => SdkError::InboundRejected(
                    "agent profile failed verification or monotonic epoch".into(),
                ),
                other => other,
            })?;
        Ok(())
    }
}

fn verified_peer(
    client: &RamfluxClient,
    owner: &str,
    value: &Value,
) -> Result<Option<PeerAvatar>, SdkError> {
    let Some(body) = value.get("body") else { return Ok(None) };
    let Some(signature) = value.get("signature").and_then(Value::as_str) else { return Ok(None) };
    let Some(authority) =
        client.current_custody_authority(owner, crate::custody::network_now()?)?
    else {
        return Ok(None);
    };
    let certificate = &authority.envelope().body.master_certificate;
    if certificate.body.account_anchor != owner {
        return Ok(None);
    }
    let hash = ramflux_protocol::custody::object_hash(certificate).map_err(|_| {
        SdkError::InboundRejected("avatar custody certificate cannot be hashed".into())
    })?;
    let epoch = certificate.body.range_index.to_string();
    if body.get("authority").and_then(|item| item.get("certificate_hash")).and_then(Value::as_str)
        != Some(hash.as_str())
        || body.get("revision").and_then(|item| item.get("writer_epoch")).and_then(Value::as_str)
            != Some(epoch.as_str())
        || !primary_matches(
            body.get("authority").and_then(|item| item.get("primary")),
            &certificate.body.primary_device_ref,
        )
        || !friends_scope(body.get("scope"))
    {
        return Ok(None);
    }
    let canonical = ramflux_protocol::canonical_json_bytes(body)
        .map_err(|_| SdkError::InboundRejected("avatar record cannot be canonicalised".into()))?;
    if !ramflux_crypto::custody::SelfSigningKey::verify_avatar_author(
        &certificate.body.self_signing_public_key,
        &canonical,
        signature,
    ) {
        return Ok(None);
    }
    Ok(Some(project(body, &epoch)?))
}

fn project(body: &Value, epoch: &str) -> Result<PeerAvatar, SdkError> {
    let seq = body
        .get("revision")
        .and_then(|item| item.get("seq"))
        .and_then(Value::as_str)
        .ok_or_else(|| SdkError::InboundRejected("avatar revision is missing".into()))?;
    let seq = super::canonical_decimal(seq)
        .map_err(|_| SdkError::InboundRejected("avatar revision is not canonical".into()))?;
    let mut row = PeerAvatar { writer_epoch: epoch.to_owned(), seq, ..PeerAvatar::default() };
    let Some(avatar) = body.get("avatar") else {
        return Err(SdkError::InboundRejected("avatar field is missing".into()));
    };
    if avatar.is_null() {
        row.tombstone = true;
        "none".clone_into(&mut row.availability);
        return Ok(row);
    }
    let object = avatar
        .as_object()
        .ok_or_else(|| SdkError::InboundRejected("avatar reference is not an object".into()))?;
    "pending".clone_into(&mut row.availability);
    row.content_digest = text(object, "content_digest");
    row.key_b64 = text(object, "key");
    row.width = number_u16(object.get("width"))?;
    row.height = number_u16(object.get("height"))?;
    row.byte_len = number_u32(object.get("byte_len"))?;
    Ok(row)
}

fn replaces(prior: &PeerAvatar, next: &PeerAvatar) -> bool {
    let prior_epoch = prior.writer_epoch.parse::<u64>().unwrap_or(0);
    let next_epoch = next.writer_epoch.parse::<u64>().unwrap_or(0);
    (next_epoch, next.seq) > (prior_epoch, prior.seq)
}

fn friends_scope(scope: Option<&Value>) -> bool {
    scope.is_some_and(|scope| {
        scope.get("kind").and_then(Value::as_str) == Some("friends")
            && scope.get("group_id").is_some_and(Value::is_null)
    })
}

fn primary_matches(
    claimed: Option<&Value>,
    primary: &ramflux_protocol::custody::DeviceRef,
) -> bool {
    claimed.is_some_and(|claimed| {
        claimed.get("account_anchor").and_then(Value::as_str)
            == Some(primary.account_anchor.as_str())
            && claimed.get("device_id").and_then(Value::as_str) == Some(primary.device_id.as_str())
            && claimed.get("device_epoch").and_then(Value::as_u64) == Some(primary.device_epoch)
    })
}

fn unavailable() -> PeerAvatar {
    PeerAvatar { availability: "unavailable".to_owned(), ..PeerAvatar::default() }
}

fn text(object: &serde_json::Map<String, Value>, key: &str) -> String {
    object.get(key).and_then(Value::as_str).unwrap_or_default().to_owned()
}

fn number_u16(value: Option<&Value>) -> Result<u16, SdkError> {
    u16::try_from(value.and_then(Value::as_u64).unwrap_or(0))
        .map_err(|_| SdkError::InboundRejected("avatar dimension does not fit".into()))
}

fn number_u32(value: Option<&Value>) -> Result<u32, SdkError> {
    u32::try_from(value.and_then(Value::as_u64).unwrap_or(0))
        .map_err(|_| SdkError::InboundRejected("avatar length does not fit".into()))
}
