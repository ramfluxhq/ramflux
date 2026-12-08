// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Admin decline stores an immutable private result at the host, not a local hide-list.
use super::{GroupEngine, Parts, commit, host, join, join_result, session, store::GroupRow};
use crate::SdkError;
use ramflux_crypto::large_group::join_decision::{
    JoinDecision, JoinOutcomeReceipt, MAX_REFUSAL_REPLY_BYTES, PrivateJoinResult,
};
use ramflux_crypto::large_group::{Genesis, LgReader, LgWriter, SignedReq};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
const OPERATIONS: &str = "rf/lg/join-decline-operations";
#[derive(Serialize, Deserialize)]
struct Target {
    p: [u8; 32],
    nonce: [u8; 16],
    reply_pk: Vec<u8>,
    request_hash: [u8; 32],
    expires_at: u64,
}
#[derive(Serialize, Deserialize)]
struct Operation {
    fingerprint: [u8; 32],
    decision_id: [u8; 16],
    target: Target,
    submission: Vec<u8>,
    result: Option<Value>,
}
fn invalid(e: impl std::fmt::Display) -> SdkError {
    host::fail("policy_rejected", e.to_string())
}
impl GroupEngine<'_> {
    pub(crate) async fn decline_request(
        &self,
        group_id: &[u8; 32],
        request_id: &str,
        operation_id: &str,
        deadline: u64,
        now: u64,
    ) -> Result<Value, SdkError> {
        if operation_id.is_empty() || operation_id.len() > 256 {
            return Err(host::fail("bad_request", "operation_id"));
        }
        let store = self.store_handle()?;
        let key = *blake3::hash(operation_id.as_bytes()).as_bytes();
        let fingerprint = super::own_control::input_fingerprint(
            "group.requests.decline",
            &json!({"group_id":host::b64(group_id),"request_id":request_id}),
        )?;
        let parts =
            Parts { mls: self.runtime.mls(), store: &store, root: join::data_root(self.client)? };
        let mut operation = if let Some(saved) = store.read::<Operation>(OPERATIONS, &key)? {
            if saved.fingerprint != fingerprint {
                return Err(host::fail("operation_conflict", "decline input changed"));
            }
            if let Some(result) = &saved.result {
                return Ok(result.clone());
            }
            saved
        } else {
            let events = super::apply::apply(&parts, group_id, now).await?;
            self.events.borrow_mut().extend(events);
            let group = commit::load_group(&store, group_id)?;
            super::ownership::require_active(&group)?;
            super::admin::require_admin(&group)?;
            let row = commit::fetch_request(&parts, &group, request_id).await?;
            Operation {
                fingerprint,
                decision_id: host::random_bytes()?,
                target: Target {
                    p: row.p,
                    nonce: row.request_nonce,
                    reply_pk: row.reply_hpke_pk.clone(),
                    request_hash: row.request_hash,
                    expires_at: row.expires_at,
                },
                submission: Vec::new(),
                result: None,
            }
        };
        let group = commit::load_group(&store, group_id)?;
        if operation.submission.is_empty() {
            let events = super::apply::apply(&parts, group_id, now).await?;
            self.events.borrow_mut().extend(events);
            let current = commit::load_group(&store, group_id)?;
            prepare(&current, &mut operation)?;
            save_prepared(&store, &key, &current, &operation, now)?;
        }
        let current =
            crate::push_keyset::unix_millis_now().ok_or_else(|| invalid("decline clock"))?;
        if deadline <= current || deadline > current.saturating_add(30_000) {
            return Err(host::fail("bad_request", "decline deadline"));
        }
        let response = tokio::time::timeout(
            std::time::Duration::from_millis(deadline - current),
            session::ident_call(
                &group.host_node_id,
                &parts.root,
                *group_id,
                "join.decide",
                &operation.submission,
            ),
        )
        .await
        .map_err(|_| host::fail("operation_pending", "decline deadline; retry same operation"))??;
        if response.status != "ok" {
            if response.status == "authority_conflict" {
                operation.submission.clear();
                store.write(OPERATIONS, &key, &operation)?;
            }
            let code = if matches!(response.status.as_str(), "forbidden" | "unauthorized") {
                "not_admin"
            } else {
                session::status_code(&response.status)
            };
            return Err(host::fail(
                code,
                if code == "not_admin" { "admin".to_owned() } else { response.status },
            ));
        }
        let receipt =
            JoinOutcomeReceipt::decode(&session::reply_bytes(&response)?).map_err(invalid)?;
        verify(&group, &operation, &receipt)?;
        super::election::retire(
            &store,
            &group,
            operation.target.p,
            operation.target.nonce,
            operation.target.request_hash,
        )?;
        match &receipt.decision {
            JoinDecision::Refused { .. } if receipt.decision_id == operation.decision_id => {}
            other => return Err(host::fail("request_decided", state(other))),
        }
        let result = json!({"state":"declined","delivery":"stored","expires_at":operation.target.expires_at});
        operation.result = Some(result.clone());
        store.write(OPERATIONS, &key, &operation)?;
        Ok(result)
    }
}
fn save_prepared(
    store: &super::store::Store,
    key: &[u8; 32],
    group: &GroupRow,
    operation: &Operation,
    now: u64,
) -> Result<(), SdkError> {
    store.project(|pending| {
        super::election::withdraw(
            pending,
            group,
            super::election::Withdrawal {
                p: operation.target.p,
                nonce: operation.target.nonce,
                request_hash: operation.target.request_hash,
                expires: operation.target.expires_at,
            },
            now,
        )?;
        pending.write(OPERATIONS, key, operation)
    })
}

fn prepare(group: &GroupRow, operation: &mut Operation) -> Result<(), SdkError> {
    super::ownership::require_active(group)?;
    super::admin::require_admin(group)?;
    let target = &operation.target;
    let result = PrivateJoinResult {
        pending_p: target.p,
        request_nonce: target.nonce,
        decision_id: operation.decision_id,
        authority_hash: group.authority_hash,
        reason: 1,
    };
    let signed =
        SignedReq::sign("join.result", &group.group_id, &group.owner_seed, result.encode());
    let cipher = join_result::seal(
        &target.reply_pk,
        &join_result::aad(&group.group_id, &target.p, &target.nonce, &operation.decision_id),
        &signed.encode(),
    )?;
    if cipher.len() > MAX_REFUSAL_REPLY_BYTES {
        return Err(host::fail("too_large", "private decline result"));
    }
    let mut body = LgWriter::default();
    body.fixed(&target.p)
        .fixed(&target.nonce)
        .fixed(&group.authority_hash)
        .fixed(&operation.decision_id)
        .var(&cipher);
    operation.submission =
        SignedReq::sign("join.decide", &group.group_id, &group.owner_seed, body.finish()).encode();
    Ok(())
}
fn verify(
    group: &GroupRow,
    operation: &Operation,
    receipt: &JoinOutcomeReceipt,
) -> Result<(), SdkError> {
    let genesis = Genesis::decode(&group.genesis).map_err(invalid)?;
    receipt.verify(&genesis.host_head_pk).map_err(invalid)?;
    let target = &operation.target;
    if receipt.group_id != group.group_id
        || receipt.pending_p != target.p
        || receipt.request_nonce != target.nonce
        || receipt.request_hash != target.request_hash
    {
        return Err(invalid("decline receipt request binding"));
    }
    if receipt.decision_id == operation.decision_id {
        let submission = SignedReq::decode(&operation.submission).map_err(invalid)?;
        let mut d = LgReader::new(&submission.body);
        let _p = d.fixed::<32>().map_err(invalid)?;
        let _nonce = d.fixed::<16>().map_err(invalid)?;
        let authority_hash = d.fixed().map_err(invalid)?;
        let _id = d.fixed::<16>().map_err(invalid)?;
        let cipher = d.var(MAX_REFUSAL_REPLY_BYTES).map_err(invalid)?;
        d.finish().map_err(invalid)?;
        if receipt.decision
            != (JoinDecision::Refused {
                issuer_p: submission.p,
                authority_hash,
                encrypted_reply: cipher.to_vec(),
            })
        {
            return Err(invalid("decline receipt payload binding"));
        }
    }
    Ok(())
}
fn state(decision: &JoinDecision) -> &'static str {
    match decision {
        JoinDecision::Joined { .. } => "joined",
        JoinDecision::Refused { .. } => "refused",
        JoinDecision::Cancelled { .. } => "cancelled",
        JoinDecision::Expired { .. } => "expired",
        JoinDecision::Dissolved { .. } => "group_dissolved",
    }
}
