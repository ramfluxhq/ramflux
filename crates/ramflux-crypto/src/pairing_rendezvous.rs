// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! RFC 9180 HPKE Base mode sealing and opening for joiner-initiated QR rendezvous.
use crate::CryptoError;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::rand_core::{TryCryptoRng, TryRng};
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, setup_receiver, setup_sender_with_rng,
};
use ramflux_protocol::custody::pairing::PairingWire;
use ramflux_protocol::custody::pairing::native::InviteToken;
use ramflux_protocol::custody::pairing::rendezvous_aad_bytes;
use ramflux_protocol::{decode_base64url, encode_base64url};
use std::convert::Infallible;
use zeroize::{Zeroize, Zeroizing};

type SuiteKem = X25519HkdfSha256;
type SuiteKdf = HkdfSha256;
type SuiteAead = ChaCha20Poly1305;

pub const RENDEZVOUS_HPKE_DOMAIN: &[u8] = b"ramflux.pairing.rendezvous.v2\0";
pub const MAX_SEALED_INVITE_RAW_BYTES: usize = 11_264;
const MIN_SEALED_INVITE_RAW_BYTES: usize = 48;
const KEM_KEY_BYTES: usize = 32;

/// Joiner's ephemeral X25519 keypair for a single QR rendezvous slot.
pub struct RendezvousKeyPair {
    sk_bytes: Zeroizing<[u8; KEM_KEY_BYTES]>,
    pk_b64: String,
}

impl std::fmt::Debug for RendezvousKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RendezvousKeyPair { redacted }")
    }
}

impl RendezvousKeyPair {
    /// Generate a fresh ephemeral X25519 keypair from OS CSPRNG.
    /// # Errors
    /// Returns [`CryptoError::RandomUnavailable`] if CSPRNG fails.
    pub fn generate() -> Result<Self, CryptoError> {
        let seed = Zeroizing::new(crate::random_32()?);
        let (sk, pk) = <SuiteKem as Kem>::derive_keypair(seed.as_ref());
        let sk_bytes_raw = Zeroizing::new(sk.to_bytes());
        let sk_arr: [u8; KEM_KEY_BYTES] = sk_bytes_raw
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::Pairing("InvalidInput"))?;
        let pk_b64 = encode_base64url(pk.to_bytes().as_slice());
        Ok(Self { sk_bytes: Zeroizing::new(sk_arr), pk_b64 })
    }

    /// Canonical unpadded base64url-encoded 32-byte X25519 public key.
    #[must_use]
    pub fn public_key_base64url(&self) -> &str {
        &self.pk_b64
    }

    /// Open a sealed `InviteToken` using this ephemeral private key and bound rendezvous context.
    /// # Errors
    /// Returns [`CryptoError::Pairing`] on invalid inputs or AEAD/HPKE context mismatch.
    pub fn open_invite_token(
        &self,
        sealed_invite: &str,
        rendezvous_id: &str,
        node_key: &str,
        node_origin: &str,
        expires_at: u64,
    ) -> Result<InviteToken, CryptoError> {
        let raw = Zeroizing::new(
            decode_base64url(sealed_invite).map_err(|_| CryptoError::Pairing("WrongContext"))?,
        );
        if !(MIN_SEALED_INVITE_RAW_BYTES..=MAX_SEALED_INVITE_RAW_BYTES).contains(&raw.len())
            || encode_base64url(raw.as_slice()) != sealed_invite
        {
            return Err(CryptoError::Pairing("WrongContext"));
        }
        let (enc_bytes, ct) = raw
            .as_slice()
            .split_at_checked(KEM_KEY_BYTES)
            .ok_or(CryptoError::Pairing("WrongContext"))?;
        let info = build_info(rendezvous_id, node_key)?;
        let aad = rendezvous_aad_bytes(rendezvous_id, node_origin, expires_at)
            .map_err(|_| CryptoError::Pairing("InvalidInput"))?;
        let sk = <SuiteKem as Kem>::PrivateKey::from_bytes(self.sk_bytes.as_slice())
            .map_err(|_| CryptoError::Pairing("WrongContext"))?;
        let encapped = <SuiteKem as Kem>::EncappedKey::from_bytes(enc_bytes)
            .map_err(|_| CryptoError::Pairing("WrongContext"))?;
        let mut ctx = setup_receiver::<SuiteAead, SuiteKdf, SuiteKem>(
            &OpModeR::Base,
            &sk,
            &encapped,
            &info,
        )
        .map_err(|_| CryptoError::Pairing("WrongContext"))?;
        let plaintext = Zeroizing::new(
            ctx.open(ct, &aad).map_err(|_| CryptoError::Pairing("WrongContext"))?,
        );
        InviteToken::from_wire_bytes(&plaintext).map_err(|_| CryptoError::Pairing("WrongContext"))
    }
}

/// Seal an `InviteToken` to `joiner_ephemeral_pk` under RFC 9180 HPKE Base mode.
/// # Errors
/// Returns [`CryptoError::Pairing`] for invalid operands/sizes, or RNG/AEAD failure.
pub fn seal_invite_token(
    invite_token: &InviteToken,
    joiner_ephemeral_pk: &str,
    rendezvous_id: &str,
    node_key: &str,
    node_origin: &str,
    expires_at: u64,
) -> Result<String, CryptoError> {
    invite_token.validate().map_err(|_| CryptoError::Pairing("InvalidInput"))?;
    let plaintext = Zeroizing::new(
        invite_token
            .to_wire_bytes()
            .map_err(|_| CryptoError::Pairing("InvalidInput"))?,
    );
    let pk_bytes = decode_b32(joiner_ephemeral_pk)?;
    let recipient_pk = <SuiteKem as Kem>::PublicKey::from_bytes(&pk_bytes)
        .map_err(|_| CryptoError::Pairing("InvalidInput"))?;
    let info = build_info(rendezvous_id, node_key)?;
    let aad = rendezvous_aad_bytes(rendezvous_id, node_origin, expires_at)
        .map_err(|_| CryptoError::Pairing("InvalidInput"))?;
    let mut rng_seed = Zeroizing::new(crate::random_32()?);
    let mut rng = SeededCsPrng::from_seed(&rng_seed);
    rng_seed.zeroize();
    let (encapped, mut ctx) = setup_sender_with_rng::<SuiteAead, SuiteKdf, SuiteKem>(
        &OpModeS::Base,
        &recipient_pk,
        &info,
        &mut rng,
    )
    .map_err(|_| CryptoError::Pairing("InvalidInput"))?;
    let ct = Zeroizing::new(ctx.seal(&plaintext, &aad).map_err(|_| CryptoError::AeadFailed)?);
    let enc = encapped.to_bytes();
    if enc.len() != KEM_KEY_BYTES {
        return Err(CryptoError::Pairing("InvalidInput"));
    }
    let total_len = KEM_KEY_BYTES
        .checked_add(ct.len())
        .filter(|len| (MIN_SEALED_INVITE_RAW_BYTES..=MAX_SEALED_INVITE_RAW_BYTES).contains(len))
        .ok_or(CryptoError::Pairing("InvalidInput"))?;
    let mut raw = Zeroizing::new(Vec::with_capacity(total_len));
    raw.extend_from_slice(enc.as_slice());
    raw.extend_from_slice(&ct);
    Ok(encode_base64url(raw.as_slice()))
}

fn decode_b32(value: &str) -> Result<[u8; KEM_KEY_BYTES], CryptoError> {
    if value.len() != 43 {
        return Err(CryptoError::Pairing("InvalidInput"));
    }
    let decoded = decode_base64url(value).map_err(|_| CryptoError::Pairing("InvalidInput"))?;
    let bytes: [u8; KEM_KEY_BYTES] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::Pairing("InvalidInput"))?;
    if encode_base64url(bytes) != value {
        return Err(CryptoError::Pairing("InvalidInput"));
    }
    Ok(bytes)
}

fn build_info(rendezvous_id: &str, node_key: &str) -> Result<Vec<u8>, CryptoError> {
    let rid_bytes = decode_b32(rendezvous_id)?;
    let nk_bytes = decode_b32(node_key)?;
    let mut info = Vec::with_capacity(RENDEZVOUS_HPKE_DOMAIN.len() + KEM_KEY_BYTES * 2);
    info.extend_from_slice(RENDEZVOUS_HPKE_DOMAIN);
    info.extend_from_slice(&rid_bytes);
    info.extend_from_slice(&nk_bytes);
    Ok(info)
}

struct SeededCsPrng {
    cipher: chacha20::ChaCha20,
}

impl SeededCsPrng {
    fn from_seed(seed: &[u8; 32]) -> Self {
        let nonce = chacha20::Nonce::from([0_u8; 12]);
        Self { cipher: chacha20::ChaCha20::new(seed.into(), &nonce) }
    }
}

impl TryRng for SeededCsPrng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0_u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0_u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        dst.fill(0);
        self.cipher.apply_keystream(dst);
        Ok(())
    }
}

impl TryCryptoRng for SeededCsPrng {}

#[cfg(test)]
mod tests {
    use super::*;
    use ramflux_protocol::custody::pairing::native::Invitation;
    use ramflux_protocol::custody::{DeviceRef, Envelope};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn sample_invite_token(node_key: &str, node_origin: &str) -> InviteToken {
        let anchor = encode_base64url([7_u8; 32]);
        InviteToken {
            schema: "ramflux.pairing.InviteToken.v2".into(),
            version: 2,
            invitation: Envelope {
                body: Invitation {
                    schema: "ramflux.pairing.Invitation.v2".into(),
                    version: 2,
                    invitation_id: encode_base64url([11_u8; 32]),
                    issuer_seq: 1,
                    request_id: encode_base64url([12_u8; 32]),
                    node_key: node_key.to_owned(),
                    public_origin: node_origin.to_owned(),
                    account_anchor: anchor.clone(),
                    primary_ref: DeviceRef {
                        account_anchor: anchor,
                        device_id: "primary-dev".into(),
                        device_epoch: 1,
                    },
                    base_record_hash: encode_base64url([13_u8; 32]),
                    base_epoch: 1,
                    purpose: "enroll".into(),
                    recipient_mode: "new".into(),
                    destination_ref: None,
                    capabilities: vec!["message".into()],
                    lease_not_before: 100,
                    lease_expires_at: 200,
                    data_selection: Vec::new(),
                    transfer_id: None,
                    created_at: 1_700_000_000,
                    expires_at: 1_700_000_300,
                },
                signature: encode_base64url([14_u8; 64]),
            },
            recipient_token: encode_base64url([15_u8; 32]),
        }
    }

    #[test]
    fn rendezvous_hpke_seal_and_open_roundtrip_and_context_bindings() -> TestResult {
        let kp = RendezvousKeyPair::generate()?;
        let wrong_kp = RendezvousKeyPair::generate()?;
        let rid = encode_base64url([21_u8; 32]);
        let other_rid = encode_base64url([22_u8; 32]);
        let nk = encode_base64url([31_u8; 32]);
        let other_nk = encode_base64url([32_u8; 32]);
        let origin = "https://node.example:8443";
        let other_origin = "https://other.example:8443";
        let exp = 1_700_000_180_u64;
        let token = sample_invite_token(&nk, origin);

        let sealed = seal_invite_token(&token, kp.public_key_base64url(), &rid, &nk, origin, exp)?;
        let opened = kp.open_invite_token(&sealed, &rid, &nk, origin, exp)?;
        assert_eq!(opened, token, "test: valid HPKE seal/open must roundtrip InviteToken");

        assert!(
            kp.open_invite_token(&sealed, &other_rid, &nk, origin, exp).is_err(),
            "test: wrong rendezvous_id must fail HPKE open"
        );
        assert!(
            kp.open_invite_token(&sealed, &rid, &other_nk, origin, exp).is_err(),
            "test: wrong node_key must fail HPKE open"
        );
        assert!(
            kp.open_invite_token(&sealed, &rid, &nk, other_origin, exp).is_err(),
            "test: wrong node_origin must fail HPKE AAD open"
        );
        assert!(
            kp.open_invite_token(&sealed, &rid, &nk, origin, exp + 1).is_err(),
            "test: wrong expires_at must fail HPKE AAD open"
        );
        assert!(
            wrong_kp.open_invite_token(&sealed, &rid, &nk, origin, exp).is_err(),
            "test: wrong keypair must fail HPKE open"
        );

        let mut raw = decode_base64url(&sealed)?;
        if let Some(last) = raw.last_mut() {
            *last ^= 0x01;
        }
        let tampered = encode_base64url(&raw);
        assert!(
            kp.open_invite_token(&tampered, &rid, &nk, origin, exp).is_err(),
            "test: tampered ciphertext must fail AEAD open"
        );

        let non_canonical = format!("{sealed}=");
        assert!(
            kp.open_invite_token(&non_canonical, &rid, &nk, origin, exp).is_err(),
            "test: padded base64url must be rejected"
        );
        Ok(())
    }
}
