// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One `AuthPSK` HPKE confirmation plus RFC 9180 Export; bulk data never uses repeated HPKE Seal.
//! The PSK is the 32-byte hybrid (ML-KEM ‖ X25519) transfer secret of the confirmed SAS, so the
//! exported data keys depend on ML-KEM even though the HPKE KEM itself is X25519 Auth.
use super::{
    CryptoError, Deserializable, HpkeSecrets, KemEnc, OpModeS, SeededCsPrng, SuiteAead, SuiteKdf,
    SuiteKem, TRANSFER_PSK_ID, enc_bytes, local_and_peer, require_transfer_psk, setup_receiver,
    setup_sender_with_rng,
};
use ::hpke::{OpModeR, PskBundle};
use ramflux_protocol::{
    custody::pairing::{PairingWire, full_transfer::DataBinding},
    decode_base64url,
};
use zeroize::{Zeroize, Zeroizing};

/// No Clone/Debug/serde: two per-connection exporter keys, destroyed with the connection.
pub struct FullDataKeys {
    pub(crate) initiator: Zeroizing<[u8; 32]>,
    pub(crate) responder: Zeroizing<[u8; 32]>,
    pub(crate) packet_context: Zeroizing<Vec<u8>>,
}
/// Locally pinned scope of one full-transfer HPKE setup: transcript hash, data binding and the
/// 32-byte hybrid transfer PSK of the confirmed SAS (`AuthPSK`).
#[derive(Clone, Copy)]
pub struct FullHpkeScope<'a> {
    pub th: &'a [u8; 32],
    pub binding: &'a DataBinding,
    pub psk: &'a [u8; 32],
}
pub struct FullSenderSetup {
    pub enc: [u8; 32],
    pub confirmation: Vec<u8>,
    pub keys: FullDataKeys,
}

fn b32(value: &str) -> Result<[u8; 32], CryptoError> {
    decode_base64url(value)
        .map_err(|_| CryptoError::Pairing("data_binding"))?
        .try_into()
        .map_err(|_| CryptoError::Pairing("data_binding"))
}
fn info(th: &[u8; 32], binding: &DataBinding) -> Result<Vec<u8>, CryptoError> {
    binding.validate()?;
    let mut info = b"ramflux.identity.transfer.full.hpke_info.v1\0".to_vec();
    info.extend_from_slice(th);
    info.extend_from_slice(&b32(&binding.transfer_id)?);
    info.extend_from_slice(&b32(&binding.manifest_hash)?);
    info.extend_from_slice(&b32(&binding.epoch)?);
    Ok(info)
}
fn exporter_context(
    role: u8,
    th: &[u8; 32],
    binding: &DataBinding,
) -> Result<Vec<u8>, CryptoError> {
    let tag: &[u8] = if role == 0 {
        b"ramflux.pairing.full.data.i.v1"
    } else {
        b"ramflux.pairing.full.data.r.v1"
    };
    let mut context = u32::try_from(tag.len())
        .map_err(|_| CryptoError::Pairing("exporter_context"))?
        .to_be_bytes()
        .to_vec();
    context.extend_from_slice(tag);
    context.extend_from_slice(th);
    context.extend_from_slice(&b32(&binding.manifest_hash)?);
    context.extend_from_slice(&b32(&binding.epoch)?);
    Ok(context)
}
fn export_keys(
    mut export: impl FnMut(&[u8], &mut [u8]) -> Result<(), CryptoError>,
    th: &[u8; 32],
    binding: &DataBinding,
) -> Result<FullDataKeys, CryptoError> {
    let packet_tag = b"ramflux.pairing.full.packet.v1";
    let mut packet_context = Zeroizing::new(Vec::with_capacity(4 + packet_tag.len() + 128));
    packet_context.extend_from_slice(
        &u32::try_from(packet_tag.len())
            .map_err(|_| CryptoError::Pairing("packet_context"))?
            .to_be_bytes(),
    );
    packet_context.extend_from_slice(packet_tag);
    packet_context.extend_from_slice(th);
    packet_context.extend_from_slice(&b32(&binding.transfer_id)?);
    packet_context.extend_from_slice(&b32(&binding.manifest_hash)?);
    packet_context.extend_from_slice(&b32(&binding.epoch)?);
    let mut keys = FullDataKeys {
        initiator: Zeroizing::new([0; 32]),
        responder: Zeroizing::new([0; 32]),
        packet_context,
    };
    export(&exporter_context(0, th, binding)?, keys.initiator.as_mut())?;
    export(&exporter_context(1, th, binding)?, keys.responder.as_mut())?;
    Ok(keys)
}
/// Fresh SAS-committed Auth key and recipient key; never use ordinary branch secrets as HPKE input.
/// `AuthPSK` with the confirmed SAS's 32-byte hybrid transfer PSK; an all-zero PSK is refused.
/// The coordinator waits for authenticated Ready before transmitting the encrypted manifest.
/// # Errors
/// Refuses malformed bindings, noncontributory/reflected keys, missing entropy or HPKE failure.
pub fn setup_full_sender(
    mut sender: HpkeSecrets,
    recipient: &[u8; 32],
    scope: FullHpkeScope<'_>,
) -> Result<FullSenderSetup, CryptoError> {
    let FullHpkeScope { th, binding, psk } = scope;
    let result = (|| {
        require_transfer_psk(psk)?;
        let bundle = PskBundle::new(psk, TRANSFER_PSK_ID)
            .map_err(|_| CryptoError::Pairing("transfer_psk"))?;
        let keys = local_and_peer(sender.as_bytes(), recipient)?;
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(seed.as_mut()).map_err(|_| CryptoError::Pairing("entropy"))?;
        let mut rng = SeededCsPrng::from_seed(&seed);
        seed.zeroize();
        let (enc, mut context) = setup_sender_with_rng::<SuiteAead, SuiteKdf, SuiteKem>(
            &OpModeS::AuthPsk((keys.local_sk, keys.local_pk), bundle),
            &keys.peer_pk,
            &info(th, binding)?,
            &mut rng,
        )
        .map_err(|_| CryptoError::Pairing("hpke_setup"))?;
        let aad = Zeroizing::new(binding.to_wire_bytes()?);
        // Exact AAD as the confirmation plaintext; TH is independently authenticated by info.
        let confirmation =
            context.seal(&aad, &aad).map_err(|_| CryptoError::Pairing("hpke_aead"))?;
        let keys = export_keys(
            |label, output| {
                context.export(label, output).map_err(|_| CryptoError::Pairing("hpke_export"))
            },
            th,
            binding,
        )?;
        Ok(FullSenderSetup { enc: enc_bytes(&enc)?, confirmation, keys })
    })();
    sender.cleanup();
    result
}
/// Verify the single bounded confirmation, then export direction-separated packet keys.
/// The 32-byte hybrid transfer PSK must be the sender's; an all-zero PSK is refused.
/// # Errors
/// Refuses another sender/transcript/epoch/context or an altered/noncanonical confirmation.
pub fn open_full_receiver(
    mut recipient: HpkeSecrets,
    sender: &[u8; 32],
    enc: &[u8; 32],
    confirmation: &[u8],
    scope: FullHpkeScope<'_>,
) -> Result<FullDataKeys, CryptoError> {
    let FullHpkeScope { th, binding, psk } = scope;
    let result = (|| {
        if confirmation.len() > DataBinding::LIMIT + 16 {
            return Err(CryptoError::Pairing("payload_size"));
        }
        require_transfer_psk(psk)?;
        let bundle = PskBundle::new(psk, TRANSFER_PSK_ID)
            .map_err(|_| CryptoError::Pairing("transfer_psk"))?;
        let keys = local_and_peer(recipient.as_bytes(), sender)?;
        let enc = KemEnc::from_bytes(enc).map_err(|_| CryptoError::Pairing("enc"))?;
        let mut context = setup_receiver::<SuiteAead, SuiteKdf, SuiteKem>(
            &OpModeR::AuthPsk(keys.peer_pk, bundle),
            &keys.local_sk,
            &enc,
            &info(th, binding)?,
        )
        .map_err(|_| CryptoError::Pairing("hpke_setup"))?;
        let aad = Zeroizing::new(binding.to_wire_bytes()?);
        let opened = Zeroizing::new(
            context.open(confirmation, &aad).map_err(|_| CryptoError::Pairing("hpke_open"))?,
        );
        if opened.as_slice() != aad.as_slice() {
            return Err(CryptoError::Pairing("hpke_confirmation"));
        }
        export_keys(
            |label, output| {
                context.export(label, output).map_err(|_| CryptoError::Pairing("hpke_export"))
            },
            th,
            binding,
        )
    })();
    recipient.cleanup();
    result
}

#[cfg(test)]
mod tests;
