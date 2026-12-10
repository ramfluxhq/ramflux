// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Private evidence binds a verified credential to a retained host receipt and accepted signer.

use ramflux_crypto::large_group::{
    BanReceipt, EnvAuth, Envelope, Genesis, LgReader, LgWriter, LogView, MAX_BAN_BINDING_BYTES,
    RemoveGround, verify_envelope_sig_digest,
};
use serde::{Deserialize, Serialize};

use super::{
    host, join, roster,
    store::{GroupRow, RosterEntry, Store},
};
use crate::SdkError;

const DOMAIN: &[u8] = b"rf-lg-ban-binding-v1";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Proof {
    pub receipt: String,
    pub credential_binding: String,
}

pub(super) fn reject(error: impl std::fmt::Display) -> SdkError {
    host::fail("policy_rejected", error.to_string())
}

pub(super) struct Verified {
    pub receipt: BanReceipt,
    pub subject: RosterEntry,
    pub by_p: [u8; 32],
    pub bytes: usize,
}

impl Proof {
    pub(super) fn capture(
        store: &Store,
        group: &GroupRow,
        entry: &LogView,
        before: &[RosterEntry],
    ) -> Result<Self, SdkError> {
        let header = &entry.envelope.header;
        let target = header.removed.first().ok_or_else(|| reject("empty ban batch"))?;
        let admission = roster::admission(store, &group.group_id, &target.p)?;
        let EnvAuth::AdminSig(signature) = &header.auth else {
            return Err(reject("ban signer"));
        };
        let payload =
            if header.blob_ref.is_some() { &[] } else { entry.envelope.payload.as_slice() };
        let digest = *blake3::hash(payload).as_bytes();
        let by = before
            .iter()
            .find(|row| {
                (row.p == group.owner_p || row.role == host::ROLE_ADMIN)
                    && verify_envelope_sig_digest(&row.p, header, &digest, signature).is_ok()
            })
            .ok_or_else(|| reject("ban accepted signer"))?;
        let binding = encode_binding(&admission, &by.p, entry.appended_at_ms, header, &digest)?;
        Ok(Self { receipt: host::b64(&entry.ban_receipt), credential_binding: host::b64(&binding) })
    }

    pub(super) fn verify(&self, store: &Store, group: &GroupRow) -> Result<Verified, SdkError> {
        let genesis = Genesis::decode(&group.genesis).map_err(reject)?;
        if genesis.group_id() != group.group_id {
            return Err(reject("ban proof genesis binding"));
        }
        let chain: Vec<Vec<u8>> =
            store.read("rf/lg/admin-chain", &group.group_id)?.unwrap_or_default();
        self.verify_prefix(&group.genesis, &chain)
    }

    pub(super) fn verify_prefix(
        &self,
        genesis: &[u8],
        chain: &[Vec<u8>],
    ) -> Result<Verified, SdkError> {
        if self.receipt.len() > 4 * ramflux_crypto::large_group::MAX_BAN_RECEIPT_BYTES.div_ceil(3)
            || self.credential_binding.len() > 4 * MAX_BAN_BINDING_BYTES.div_ceil(3)
        {
            return Err(reject("ban evidence encoding bound"));
        }
        let receipt_bytes = host::b64_bytes(&self.receipt)?;
        let binding = host::b64_bytes(&self.credential_binding)?;
        if binding.len() > MAX_BAN_BINDING_BYTES {
            return Err(reject("ban binding bound"));
        }
        let receipt = BanReceipt::decode(&receipt_bytes).map_err(reject)?;
        let installed = Genesis::decode(genesis).map_err(reject)?;
        let group_id = installed.group_id();
        receipt.verify(&installed.host_head_pk, &group_id).map_err(reject)?;
        let mut input = LgReader::new(&binding);
        if input.var(DOMAIN.len()).map_err(reject)? != DOMAIN {
            return Err(reject("ban binding domain"));
        }
        let _kind = ramflux_crypto::large_group::JoinKind::from_code(input.u8().map_err(reject)?)
            .map_err(reject)?;
        let join_pk_id = input.fixed().map_err(reject)?;
        let opened = join::parse_opened(input.var(MAX_BAN_BINDING_BYTES).map_err(reject)?)?;
        join::roster_checks(&group_id, &opened, &join_pk_id)?;
        let by_p = input.fixed().map_err(reject)?;
        let appended = input.u64().map_err(reject)?;
        let envelope =
            Envelope::decode(input.var(MAX_BAN_BINDING_BYTES).map_err(reject)?).map_err(reject)?;
        let digest = input.fixed().map_err(reject)?;
        input.finish().map_err(reject)?;
        let header = &envelope.header;
        let body = &receipt.body;
        let EnvAuth::AdminSig(signature) = &header.auth else {
            return Err(reject("ban evidence signature"));
        };
        let authority = super::join_result::authority(genesis, chain, Some(body.authority_hash))?;
        if header.group_id != group_id
            || header.post_id != body.ban_id
            || header.authority_hash != body.authority_hash
            || authority.role(&by_p) == host::ROLE_MEMBER
            || authority.log_seq >= body.ban_log_seq
            || header.removed.iter().any(|row| row.ground != RemoveGround::Ban)
            || header.removed.iter().map(|row| row.p).collect::<Vec<_>>() != body.removed_p
            || !body.removed_p.contains(&opened.p)
            || header.chain_hash_from_payload_digest(&digest, appended, body.ban_log_seq)
                != body.accepted_entry_hash
        {
            return Err(reject("ban evidence accepted binding"));
        }
        verify_envelope_sig_digest(&by_p, header, &digest, signature).map_err(reject)?;
        Ok(Verified {
            receipt,
            subject: join::roster_entry(&opened)?,
            by_p,
            bytes: receipt_bytes.len() + binding.len(),
        })
    }
}

fn encode_binding(
    admission: &roster::Admission,
    by_p: &[u8; 32],
    appended_at_ms: u64,
    header: &ramflux_crypto::large_group::EnvHeader,
    digest: &[u8; 32],
) -> Result<Vec<u8>, SdkError> {
    let mut out = LgWriter::new(DOMAIN);
    out.u8(admission.kind)
        .fixed(&admission.join_pk_id)
        .var(&admission.raw)
        .fixed(by_p)
        .u64(appended_at_ms)
        .var(&Envelope { header: header.clone(), payload: Vec::new() }.encode())
        .fixed(digest);
    let bytes = out.finish();
    if bytes.len() > MAX_BAN_BINDING_BYTES {
        return Err(host::fail("ban_capacity", "credential binding bytes"));
    }
    Ok(bytes)
}

pub(super) fn binding_size(
    store: &Store,
    group: &GroupRow,
    header: &ramflux_crypto::large_group::EnvHeader,
) -> Result<usize, SdkError> {
    let first = header.removed.first().ok_or_else(|| reject("empty ban batch"))?;
    let admission = roster::admission(store, &group.group_id, &first.p)?;
    let mut sizing = header.clone();
    // Reserve the optional late blob reference as well; no synthetic header leaves this function.
    sizing.blob_ref = Some([0; 32]);
    sizing.join_pk_new = Some(vec![0; ramflux_crypto::large_group::MAX_JOIN_PK_BYTES]);
    Ok(encode_binding(&admission, &super::display::our_p(&group.owner_seed), 0, &sizing, &[0; 32])?
        .len())
}
