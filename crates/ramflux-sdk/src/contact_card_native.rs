// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Native portable cards retain the master anchor and certified primary provenance.
use crate::{ContactCardBody, ContactNode, ContactReason, SdkError};
use ramflux_protocol::custody::{
    ContactCardV3, ContactCardV4, Envelope, MAX_CONTACT_CARD_V3_BYTES, MAX_CONTACT_CARD_V4_BYTES,
};

const CARD_V3_PREFIX: &str = "ramflux-card:v3:";
const LINK_V3_PREFIX: &str = "ramflux://contact/v3/";
const CARD_V4_PREFIX: &str = "ramflux-card:v4:";
const LINK_V4_PREFIX: &str = "ramflux://contact/v4/";

pub(crate) fn is_native(input: &str) -> bool {
    input.starts_with(CARD_V3_PREFIX)
        || input.starts_with(LINK_V3_PREFIX)
        || input.starts_with(CARD_V4_PREFIX)
        || input.starts_with(LINK_V4_PREFIX)
}

pub(crate) fn encode(
    card: &Envelope<ContactCardV3>,
    now: i64,
) -> Result<(String, String), SdkError> {
    let encoded = ramflux_protocol::encode_base64url(ramflux_protocol::canonical_json_bytes(card)?);
    let text = format!("{CARD_V3_PREFIX}{encoded}");
    let link = format!("{LINK_V3_PREFIX}{encoded}");
    parse(&text, now)?;
    Ok((text, link))
}

pub(crate) fn encode_v4(card: &ContactCardV4, now: i64) -> Result<(String, String), SdkError> {
    let encoded = ramflux_protocol::encode_base64url(ramflux_protocol::canonical_json_bytes(card)?);
    let qr_card = format!("{CARD_V4_PREFIX}{encoded}");
    let link = format!("{LINK_V4_PREFIX}{encoded}");
    if qr_card.len().max(link.len()) > MAX_CONTACT_CARD_V4_BYTES {
        return Err(ContactReason::InvalidCard.into());
    }
    parse(&qr_card, now)?;
    parse(&link, now)?;
    Ok((qr_card, link))
}

pub(crate) fn parse(input: &str, now: i64) -> Result<ContactCardBody, SdkError> {
    if input.starts_with(CARD_V4_PREFIX) || input.starts_with(LINK_V4_PREFIX) {
        return parse_v4(input, now);
    }
    parse_v3(input, now)
}

fn parse_v3(input: &str, now: i64) -> Result<ContactCardBody, SdkError> {
    if input.len() > MAX_CONTACT_CARD_V3_BYTES {
        return Err(ContactReason::InvalidCard.into());
    }
    let encoded = input
        .strip_prefix(CARD_V3_PREFIX)
        .or_else(|| input.strip_prefix(LINK_V3_PREFIX))
        .ok_or(ContactReason::InvalidCard)?;
    let bytes =
        ramflux_protocol::decode_base64url(encoded).map_err(|_| ContactReason::InvalidCard)?;
    let card: Envelope<ContactCardV3> =
        ramflux_protocol::custody::decode(&bytes, MAX_CONTACT_CARD_V3_BYTES)
            .map_err(|_| ContactReason::InvalidCard)?;
    if ramflux_protocol::canonical_json_bytes(&card)? != bytes {
        return Err(ContactReason::InvalidCard.into());
    }
    let clock = u64::try_from(now).map_err(|_| ContactReason::InvalidCard)?;
    if card.body.expires_at <= clock {
        return Err(ContactReason::CardExpired.into());
    }
    ramflux_crypto::custody::verify_contact_card_v3(&card, clock)
        .map_err(|_| ContactReason::CardSignatureInvalid)?;
    let mut body = ContactCardBody {
        version: 1,
        principal_id: card.body.principal_id,
        root_commitment: card.body.account_anchor,
        root_public_key: card.body.master_public_key,
        node: ContactNode {
            url: card.body.node_url,
            key_fingerprint: card.body.node_key_fingerprint,
        },
        display_name: Some(card.body.display_name),
        kind_asserted: Some(
            principal_kind_str(card.body.master_certificate.body.principal_kind).into(),
        ),
        issued_at: i64::try_from(card.body.issued_at).map_err(|_| ContactReason::InvalidCard)?,
        expires_at: i64::try_from(card.body.expires_at).map_err(|_| ContactReason::InvalidCard)?,
        native_authority: None,
    };
    crate::contact_card::validate(&body, now)?;
    body.version = 3;
    body.native_authority = Some(crate::contact_card::ContactCardAuthority {
        reach: card.body.reach,
        head_hash: card.body.authority_head_hash,
        epoch: card.body.authority_epoch,
        master_certificate_hash: ramflux_protocol::custody::object_hash(
            &card.body.master_certificate,
        )?,
    });
    Ok(body)
}

fn parse_v4(input: &str, now: i64) -> Result<ContactCardBody, SdkError> {
    if input.len() > MAX_CONTACT_CARD_V4_BYTES {
        return Err(ContactReason::InvalidCard.into());
    }
    let encoded = input
        .strip_prefix(CARD_V4_PREFIX)
        .or_else(|| input.strip_prefix(LINK_V4_PREFIX))
        .ok_or(ContactReason::InvalidCard)?;
    let bytes =
        ramflux_protocol::decode_base64url(encoded).map_err(|_| ContactReason::InvalidCard)?;
    if ramflux_protocol::encode_base64url(&bytes) != encoded {
        return Err(ContactReason::InvalidCard.into());
    }
    let card: ContactCardV4 = ramflux_protocol::custody::decode(&bytes, MAX_CONTACT_CARD_V4_BYTES)
        .map_err(|_| ContactReason::InvalidCard)?;
    if ramflux_protocol::canonical_json_bytes(&card)? != bytes {
        return Err(ContactReason::InvalidCard.into());
    }
    let _clock = u64::try_from(now).map_err(|_| ContactReason::InvalidCard)?;
    if card.version != 4
        || !canonical_32b(&card.account_anchor)
        || !canonical_32b(&card.master_certificate_hash)
        || !canonical_32b(&card.authority_head_hash)
        || card.authority_epoch == 0
        || card.authority_epoch > ramflux_protocol::MAX_SAFE_JSON_INTEGER
        || card.node_key_fingerprint.len() != 64
        || !card.node_key_fingerprint.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || ramflux_protocol::normalize_profile_display_name(&card.display_name).ok().as_deref()
            != Some(card.display_name.as_str())
    {
        return Err(ContactReason::InvalidCard.into());
    }
    let body = ContactCardBody {
        version: 3,
        principal_id: card.principal_id,
        root_commitment: card.account_anchor,
        root_public_key: String::new(),
        node: ContactNode { url: card.node_url, key_fingerprint: card.node_key_fingerprint },
        display_name: Some(card.display_name),
        kind_asserted: Some(principal_kind_str(card.principal_kind).into()),
        issued_at: i64::try_from(card.issued_at).map_err(|_| ContactReason::InvalidCard)?,
        expires_at: i64::try_from(card.expires_at).map_err(|_| ContactReason::InvalidCard)?,
        native_authority: Some(crate::contact_card::ContactCardAuthority {
            reach: None,
            head_hash: card.authority_head_hash,
            epoch: card.authority_epoch,
            master_certificate_hash: card.master_certificate_hash,
        }),
    };
    crate::contact_card::validate_metadata(&body, now)?;
    Ok(body)
}

fn canonical_32b(value: &str) -> bool {
    value.len() == 43
        && ramflux_protocol::decode_base64url(value).is_ok_and(|bytes| {
            bytes.len() == 32 && ramflux_protocol::encode_base64url(&bytes) == value
        })
}

const fn principal_kind_str(kind: ramflux_protocol::PrincipalKind) -> &'static str {
    match kind {
        ramflux_protocol::PrincipalKind::Human => "human",
        ramflux_protocol::PrincipalKind::HeadlessAi => "headless_ai",
        ramflux_protocol::PrincipalKind::Bot => "bot",
        ramflux_protocol::PrincipalKind::Workflow => "workflow",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::contact_resolution::verify_native_card_head;
    use crate::custody::{
        BornAccount, RecoveryCeremony,
        tests::{Root, TestVault, create_with_phrase},
    };
    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
    fn card(
        account: &BornAccount,
        vault: &TestVault,
        now: u64,
    ) -> TestResult<Envelope<ContactCardV3>> {
        Ok(account.sign_contact_card(
            vault,
            ContactCardV3 {
                reach: None,
                version: 3,
                principal_id: account.record().body.principal_id.clone(),
                account_anchor: account.record().body.account_anchor.clone(),
                master_public_key: account
                    .record()
                    .body
                    .master_certificate
                    .body
                    .master_public_key
                    .clone(),
                master_certificate: account.record().body.master_certificate.clone(),
                authority_head_hash: ramflux_protocol::custody::object_hash(account.record())?,
                authority_epoch: account.record().body.device_set_epoch,
                devices: account.record().body.devices.clone(),
                node_url: "https://node.example".into(),
                node_key_fingerprint: crate::contact_node_fingerprint(
                    &ramflux_crypto::fixture_public_key_base64url(),
                )?,
                display_name: account.record().body.profile.display_name.clone(),
                issued_at: now,
                expires_at: now + 3600,
            },
            now,
        )?)
    }
    fn manifest(account: &BornAccount) -> TestResult<crate::prekey::SdkDeviceManifestResponse> {
        Ok(crate::prekey::SdkDeviceManifestResponse::from_native(
            ramflux_protocol::custody::CustodyManifest {
                publication: account.publication(),
                custodian_publication: None,
                devices: Vec::new(),
            },
        )?)
    }
    #[test]
    fn native_cards_verify_master_chain_and_cannot_reuse_a_revoked_self_signing_key() -> TestResult
    {
        let root = Root::new()?;
        let vault = TestVault::default();
        let now = crate::custody::network_now()?;
        let (prior, phrase) = create_with_phrase(&root.0, "card", &vault, now)?;
        let old_key = vault.primary_for_public_key(
            &prior.record().body.master_certificate.body.self_signing_public_key,
        )?;
        let original = card(&prior, &vault, now)?;
        let (text, link) = encode(&original, i64::try_from(now)?)?;
        for input in [&text, &link] {
            let parsed = crate::parse_contact_card(input, i64::try_from(now)?)?;
            assert_eq!(parsed.version, 3);
            assert_eq!(parsed.root_commitment, prior.record().body.account_anchor);
            verify_native_card_head(Some(&parsed), &manifest(&prior)?)?;
        }
        let pending = RecoveryCeremony::begin(&root.0, "card", now)?;
        let replacement =
            pending.confirm(&phrase, &prior.record().body.account_anchor, &vault, now)?;
        let updated = manifest(&replacement)?;
        let parsed = crate::parse_contact_card(&text, i64::try_from(now)?)?;
        assert!(verify_native_card_head(Some(&parsed), &updated).is_err());
        let mut forged = original;
        // A stolen old primary can name the public new head, but cannot replace its certificate.
        forged.body.authority_head_hash =
            ramflux_protocol::custody::object_hash(replacement.record())?;
        forged.signature = ramflux_crypto::sign_canonical_bytes_with_seed(
            &ramflux_protocol::custody::signing_bytes(
                ramflux_protocol::custody::CONTACT_CARD_V3_DOMAIN,
                &forged.body,
            )?,
            *old_key.vault_seed(),
        );
        let (text, _) = encode(&forged, i64::try_from(now)?)?;
        let parsed = crate::parse_contact_card(&text, i64::try_from(now)?)?;
        assert!(verify_native_card_head(Some(&parsed), &updated).is_err());
        let (fresh, _) = encode(&card(&replacement, &vault, now)?, i64::try_from(now)?)?;
        verify_native_card_head(
            Some(&crate::parse_contact_card(&fresh, i64::try_from(now)?)?),
            &updated,
        )?;
        let mut substituted = card(&replacement, &vault, now)?;
        substituted.body.master_certificate.signature =
            prior.record().body.master_certificate.signature.clone();
        assert!(encode(&substituted, i64::try_from(now)?).is_err());
        Ok(())
    }
}
