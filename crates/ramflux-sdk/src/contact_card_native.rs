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
    let encoded = ramflux_protocol::encode_base64url(encode_v4_bytes(card)?);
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
    const MAX_ENCODED_CARD_V3_LEN: usize = (MAX_CONTACT_CARD_V3_BYTES * 4).div_ceil(3);
    if input.len() > LINK_V3_PREFIX.len() + MAX_ENCODED_CARD_V3_LEN {
        return Err(ContactReason::InvalidCard.into());
    }
    let encoded = input
        .strip_prefix(CARD_V3_PREFIX)
        .or_else(|| input.strip_prefix(LINK_V3_PREFIX))
        .ok_or(ContactReason::InvalidCard)?;
    if encoded.len() > MAX_ENCODED_CARD_V3_LEN {
        return Err(ContactReason::InvalidCard.into());
    }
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
    if bytes.len() > MAX_CONTACT_CARD_V4_BYTES
        || ramflux_protocol::encode_base64url(&bytes) != encoded
    {
        return Err(ContactReason::InvalidCard.into());
    }
    let card = decode_v4_bytes(&bytes)?;
    let _clock = u64::try_from(now).map_err(|_| ContactReason::InvalidCard)?;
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

fn encode_v4_bytes(card: &ContactCardV4) -> Result<Vec<u8>, ContactReason> {
    if card.version != 4
        || card.authority_epoch == 0
        || card.authority_epoch > ramflux_protocol::MAX_SAFE_JSON_INTEGER
        || card.issued_at > ramflux_protocol::MAX_SAFE_JSON_INTEGER
        || card.expires_at > ramflux_protocol::MAX_SAFE_JSON_INTEGER
        || ramflux_protocol::normalize_profile_display_name(&card.display_name).ok().as_deref()
            != Some(card.display_name.as_str())
    {
        return Err(ContactReason::InvalidCard);
    }
    let kind_byte = match card.principal_kind {
        ramflux_protocol::PrincipalKind::Human => 1_u8,
        ramflux_protocol::PrincipalKind::HeadlessAi => 2_u8,
        ramflux_protocol::PrincipalKind::Bot => 3_u8,
        ramflux_protocol::PrincipalKind::Workflow => 4_u8,
    };
    let anchor = decode_canonical_32b(&card.account_anchor).ok_or(ContactReason::InvalidCard)?;
    let master_cert =
        decode_canonical_32b(&card.master_certificate_hash).ok_or(ContactReason::InvalidCard)?;
    let head = decode_canonical_32b(&card.authority_head_hash).ok_or(ContactReason::InvalidCard)?;
    let fingerprint =
        decode_lowercase_hex_32b(&card.node_key_fingerprint).ok_or(ContactReason::InvalidCard)?;
    let mut out = Vec::with_capacity(256);
    out.push(4_u8);
    out.push(kind_byte);
    out.extend_from_slice(&anchor);
    out.extend_from_slice(&master_cert);
    out.extend_from_slice(&head);
    out.extend_from_slice(&fingerprint);
    out.extend_from_slice(&card.authority_epoch.to_be_bytes());
    out.extend_from_slice(&card.issued_at.to_be_bytes());
    out.extend_from_slice(&card.expires_at.to_be_bytes());
    write_len_str(&mut out, &card.principal_id, 1, 256)?;
    write_len_str(&mut out, &card.node_url, 1, 512)?;
    write_len_str(&mut out, &card.display_name, 0, 256)?;
    Ok(out)
}

fn decode_v4_bytes(bytes: &[u8]) -> Result<ContactCardV4, ContactReason> {
    let mut reader = ByteReader { bytes, offset: 0 };
    if reader.read_u8() != Some(4) {
        return Err(ContactReason::InvalidCard);
    }
    let principal_kind = match reader.read_u8() {
        Some(1) => ramflux_protocol::PrincipalKind::Human,
        Some(2) => ramflux_protocol::PrincipalKind::HeadlessAi,
        Some(3) => ramflux_protocol::PrincipalKind::Bot,
        Some(4) => ramflux_protocol::PrincipalKind::Workflow,
        _ => return Err(ContactReason::InvalidCard),
    };
    let account_anchor = ramflux_protocol::encode_base64url(
        reader.read_array::<32>().ok_or(ContactReason::InvalidCard)?,
    );
    let master_certificate_hash = ramflux_protocol::encode_base64url(
        reader.read_array::<32>().ok_or(ContactReason::InvalidCard)?,
    );
    let authority_head_hash = ramflux_protocol::encode_base64url(
        reader.read_array::<32>().ok_or(ContactReason::InvalidCard)?,
    );
    let node_key_fingerprint =
        encode_lowercase_hex_32b(&reader.read_array::<32>().ok_or(ContactReason::InvalidCard)?);
    let authority_epoch = reader.read_u64_be().ok_or(ContactReason::InvalidCard)?;
    let issued_at = reader.read_u64_be().ok_or(ContactReason::InvalidCard)?;
    let expires_at = reader.read_u64_be().ok_or(ContactReason::InvalidCard)?;
    if authority_epoch == 0
        || authority_epoch > ramflux_protocol::MAX_SAFE_JSON_INTEGER
        || issued_at > ramflux_protocol::MAX_SAFE_JSON_INTEGER
        || expires_at > ramflux_protocol::MAX_SAFE_JSON_INTEGER
    {
        return Err(ContactReason::InvalidCard);
    }
    let principal_id = reader.read_str(1, 256).ok_or(ContactReason::InvalidCard)?;
    let node_url = reader.read_str(1, 512).ok_or(ContactReason::InvalidCard)?;
    let display_name = reader.read_str(0, 256).ok_or(ContactReason::InvalidCard)?;
    if reader.offset != bytes.len()
        || ramflux_protocol::normalize_profile_display_name(&display_name).ok().as_deref()
            != Some(display_name.as_str())
    {
        return Err(ContactReason::InvalidCard);
    }
    let card = ContactCardV4 {
        version: 4,
        principal_id,
        account_anchor,
        principal_kind,
        master_certificate_hash,
        authority_head_hash,
        authority_epoch,
        node_url,
        node_key_fingerprint,
        display_name,
        issued_at,
        expires_at,
    };
    if encode_v4_bytes(&card)? != bytes {
        return Err(ContactReason::InvalidCard);
    }
    Ok(card)
}

fn write_len_str(
    out: &mut Vec<u8>,
    value: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), ContactReason> {
    if value.len() < min_len || value.len() > max_len {
        return Err(ContactReason::InvalidCard);
    }
    let len = u16::try_from(value.len()).map_err(|_| ContactReason::InvalidCard)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

struct ByteReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl ByteReader<'_> {
    fn read_u8(&mut self) -> Option<u8> {
        let byte = *self.bytes.get(self.offset)?;
        self.offset = self.offset.checked_add(1)?;
        Some(byte)
    }

    fn read_array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let end = self.offset.checked_add(N)?;
        let slice = self.bytes.get(self.offset..end)?;
        self.offset = end;
        slice.try_into().ok()
    }

    fn read_u16_be(&mut self) -> Option<u16> {
        self.read_array::<2>().map(u16::from_be_bytes)
    }

    fn read_u64_be(&mut self) -> Option<u64> {
        self.read_array::<8>().map(u64::from_be_bytes)
    }

    fn read_str(&mut self, min_len: usize, max_len: usize) -> Option<String> {
        let len = usize::from(self.read_u16_be()?);
        if len < min_len || len > max_len {
            return None;
        }
        let end = self.offset.checked_add(len)?;
        let slice = self.bytes.get(self.offset..end)?;
        self.offset = end;
        std::str::from_utf8(slice).ok().map(str::to_owned)
    }
}

fn decode_canonical_32b(value: &str) -> Option<[u8; 32]> {
    if value.len() != 43 {
        return None;
    }
    let bytes = ramflux_protocol::decode_base64url(value).ok()?;
    if ramflux_protocol::encode_base64url(&bytes) != value {
        return None;
    }
    bytes.try_into().ok()
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn decode_lowercase_hex_32b(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let raw = hex.as_bytes();
    let mut out = [0_u8; 32];
    for (index, slot) in out.iter_mut().enumerate() {
        let base = index.checked_mul(2)?;
        let hi = hex_nibble(*raw.get(base)?)?;
        let lo = hex_nibble(*raw.get(base.checked_add(1)?)?)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn encode_lowercase_hex_32b(bytes: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub(crate) const fn principal_kind_str(kind: ramflux_protocol::PrincipalKind) -> &'static str {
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
        forged.signature =
            ramflux_crypto::custody::HybridSigningKey::from_seed(&old_key.vault_seed())?
                .try_sign_base64url(&ramflux_protocol::custody::signing_bytes(
                    ramflux_protocol::custody::CONTACT_CARD_V3_DOMAIN,
                    &forged.body,
                )?)?;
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
