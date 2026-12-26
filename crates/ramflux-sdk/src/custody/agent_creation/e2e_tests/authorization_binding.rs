// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! `agent_creation_authorization_binding` (contract 7.2 and 7.4, decision r14). An approved request
//! is bound to its exact plan, signer, owner, device and epoch, human head, keys, capability,
//! decision identity and signature, and a remote packet confirms nothing by its own flag.
//! SDK-side refusals run the production machine, client and store code on the desktop and phone
//! roots. Node-side refusals run the real admission over TLS through `connect_for_proof` and
//! `prove`; the node's full input matrix already exists in `node-core`
//! (`custody_service/admission/agent_publish_tests.rs`) and is not repeated here.
//! The primary phone is the native fixture of `test_support`, not a network-paired device.
use super::super::test_support::{
    OwnRouter, Pair, TestNode, TestResult, assert_items_gone, assert_items_present,
    assert_no_account, capable, decide_body, desk_create, desk_record, now, pair, phone_decides,
    primary_decision_as, root_of, store_of, vault_of,
};
use crate::SdkError;
use crate::custody::agent_creation::{
    AgentCreationState, AgentFailure, AgentPublishing, apply_decision, commit_approved,
    first_action, load_publishing, primary_branch_public_key, receive_plan,
    require_agent_custody_authorization,
};
use crate::custody::{CustodyConnection, PrimaryVault};
use crate::time::FixedClock;
use ramflux_protocol::custody::{
    CustodyProofAction, CustodyRefusal, CustodyServerFrame, DeviceRef, Publication, RegisterPlan,
    RegisterPurpose, decode_register_decision, decode_register_plan, encode_register_decision,
    encode_register_plan, register_plan_hash,
};
use ramflux_protocol::{PrincipalKind, encode_base64url};

fn scenario(case: impl std::future::Future<Output = TestResult>) -> TestResult {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(crate::bus::credentials::contract_tests::deadline(Box::pin(case)))
}

/// The desktop store of the human account of `pair`.
fn desk_store(pair: &Pair) -> TestResult<crate::custody::agent_creation::AgentCreationStore> {
    let human = pair.laptop.client.account_db()?.local_account_id.clone();
    Ok(store_of(&root_of(&pair.laptop)?, &human)?)
}

/// The on-disk file of one creation record of the desktop (`agent_creation/<request>.json`).
fn record_file(pair: &Pair, request_id: &str) -> TestResult<std::path::PathBuf> {
    let human = pair.laptop.client.account_db()?.local_account_id.clone();
    let path = root_of(&pair.laptop)?
        .join("custody_accounts")
        .join(human)
        .join("agent_creation")
        .join(format!("{request_id}.json"));
    if !path.exists() {
        return Err(format!("test: the desktop record file is at {}", path.display()).into());
    }
    Ok(path)
}

/// Every plan field, each changed on its own. Changing any one of them must break the bind
/// between the approved decision and the stored plan.
fn plan_mutations(plan: &RegisterPlan) -> Vec<(&'static str, RegisterPlan)> {
    let mut mutated = Vec::new();
    let mut push = |name: &'static str, change: fn(&mut RegisterPlan)| {
        let mut changed = plan.clone();
        change(&mut changed);
        mutated.push((name, changed));
    };
    push("schema", |p| p.schema.push('x'));
    push("version", |p| p.version += 1);
    push("request_id", |p| p.request_id.push('x'));
    push("purpose", |p| {
        p.purpose = match p.purpose {
            RegisterPurpose::Create => RegisterPurpose::Rebind,
            RegisterPurpose::Rebind => RegisterPurpose::Create,
        }
    });
    push("owner_anchor", |p| p.owner_anchor = encode_base64url([0x51; 32]));
    push("human_head_hash", |p| p.human_head_hash = encode_base64url([0x52; 32]));
    push("human_primary", |p| p.human_primary.device_id.push('x'));
    push("desktop", |p| p.desktop.device_id.push('x'));
    push("agent_anchor", |p| p.agent_anchor = encode_base64url([0x53; 32]));
    push("principal_id", |p| p.principal_id.push('x'));
    push("agent_device", |p| p.agent_device.device_id.push('x'));
    push("master_public_key", |p| {
        p.master_public_key =
            ramflux_crypto::custody::HybridSigningKey::from_seed_infallible(&[0x54; 32])
                .public_key_base64url();
    });
    push("self_signing_public_key", |p| {
        p.self_signing_public_key =
            ramflux_crypto::custody::HybridSigningKey::from_seed_infallible(&[0x55; 32])
                .public_key_base64url();
    });
    push("branch_signing_public_key", |p| {
        p.branch_signing_public_key =
            ramflux_crypto::custody::HybridSigningKey::from_seed_infallible(&[0x56; 32])
                .public_key_base64url();
    });
    push("agreement_public_key", |p| p.agreement_public_key = encode_base64url([0x57; 32]));
    push("capabilities", |p| p.capabilities.push("extra".into()));
    push("display_name", |p| p.display_name.push('x'));
    push("certificate_issued_at", |p| p.certificate_issued_at += 1);
    push("branch_not_before", |p| p.branch_not_before += 1);
    push("branch_expires_at", |p| p.branch_expires_at += 1);
    push("master_cert_id", |p| p.master_cert_id.push('x'));
    push("branch_cert_id", |p| p.branch_cert_id.push('x'));
    push("profile", |p| p.profile.responsibility.push('x'));
    push("issued_at", |p| p.issued_at += 1);
    push("expires_at", |p| p.expires_at += 1);
    push("previous_agent_head_hash", |p| {
        p.previous_agent_head_hash = Some(encode_base64url([0x58; 32]));
    });
    push("previous_master_certificate_hash", |p| {
        p.previous_master_certificate_hash = Some(encode_base64url([0x59; 32]));
    });
    push("next_range", |p| p.next_range += 1);
    mutated
}

#[test]
fn every_altered_plan_field_after_approval_is_refused_by_the_desktop_store() -> TestResult {
    let mut pair = pair("binding-fields")?;
    scenario(altered_fields_case(&mut pair))
}

/// The desktop holds an approved request. Each altered plan field, written to the record file
/// with the approval kept, is refused by the store's own consistency check that every read runs.
async fn altered_fields_case(pair: &mut Pair) -> TestResult {
    let vault = vault_of(&pair.laptop.client)?;
    let at = now()?;
    let record = desk_create(pair, vault.as_ref(), at)?;
    phone_decides(pair, &OwnRouter::new()?, &record, true, now()?).await?;
    let store = desk_store(pair)?;
    let approved = desk_record(pair, &record.request_id)?;
    assert_eq!(approved.state, AgentCreationState::Authorized);
    let file = record_file(pair, &record.request_id)?;
    let original = std::fs::read(&file)?;
    let plan = decode_register_plan(&approved.plan_bytes()?)?;
    let mutations = plan_mutations(&plan);
    assert_eq!(mutations.len(), 28, "every field of the 28-field plan is covered");
    for (name, changed) in &mutations {
        let mut altered = approved.clone();
        altered.plan_b64 = encode_base64url(
            ramflux_protocol::canonical_json_bytes(changed)
                .map_err(|_| "test: the plan serialises")?,
        );
        std::fs::write(&file, serde_json::to_vec(&altered)?)?;
        assert!(store.load(&record.request_id).is_err(), "an altered `{name}` is refused");
    }
    std::fs::write(&file, &original)?;
    assert_eq!(desk_record(pair, &record.request_id)?.state, AgentCreationState::Authorized);
    Ok(())
}

#[test]
fn a_decision_for_another_request_a_forged_signature_and_a_swapped_key_are_refused() -> TestResult {
    let mut pair = pair("binding-decision")?;
    scenario(decision_case(&mut pair))
}

/// One desktop, two requests. The phone approves the first; its decision is then offered to the
/// second request (replay), with a forged signature and with a different primary key. Each is
/// refused, and the genuine decision for the first request is accepted.
async fn decision_case(pair: &mut Pair) -> TestResult {
    let vault = vault_of(&pair.laptop.client)?;
    let phone_vault = vault_of(&pair.phone.client)?;
    let at = now()?;
    let first = desk_create(pair, vault.as_ref(), at)?;
    let router = OwnRouter::new()?;
    router.route(&mut pair.laptop, &mut pair.phone, 1).await?;
    let hash = first.request_hash.clone();
    let fixture = pair.phone.client.native_bus_fixture.as_ref().ok_or("test: the phone fixture")?;
    fixture.vault.arm_agent_decision(&hash)?;
    pair.phone.client.agent_creation_decide(
        phone_vault.as_ref(),
        &decide_body(&first.request_id, &hash, Some(true)),
        now()?,
    )?;
    let phone_store =
        store_of(&root_of(&pair.phone)?, &pair.phone.client.account_db()?.local_account_id)?;
    let decision = phone_store
        .load(&first.request_id)?
        .ok_or("test: the phone decision")?
        .decision_bytes()?
        .ok_or("test: the decision is saved")?;
    let second = desk_create(pair, vault.as_ref(), at)?;
    let store = desk_store(pair)?;
    let plan = decode_register_plan(&first.plan_bytes()?)?;
    let key = primary_branch_public_key(
        pair.laptop.client.born_v3_account.as_deref().ok_or("test: the human record")?.record(),
        &plan.human_primary,
        now()?,
    )?;
    let at_decision = now()?;

    let replayed =
        apply_decision(&store, vault.as_ref(), &second.request_id, &decision, &key, at_decision);
    assert!(replayed.is_err(), "a decision for one request is not accepted for another");
    assert_eq!(
        desk_record(pair, &second.request_id)?.state,
        AgentCreationState::AuthorizationPending
    );

    let forger_key = ramflux_crypto::create_custody_device_branch_from_seed(
        "forger",
        "forger-device",
        1,
        &[0x66; 32],
    );
    let genuine = decode_register_decision(&decision)?;
    let forged_envelope =
        ramflux_crypto::custody::sign_register_decision(&forger_key, genuine.body.clone())?;
    let forged_bytes = encode_register_decision(&forged_envelope)?;
    assert!(
        apply_decision(&store, vault.as_ref(), &first.request_id, &forged_bytes, &key, at_decision)
            .is_err()
    );

    let swapped = ramflux_crypto::custody::HybridSigningKey::from_seed_infallible(&[0x42; 32])
        .public_key_base64url();
    assert!(
        apply_decision(&store, vault.as_ref(), &first.request_id, &decision, &swapped, at_decision)
            .is_err()
    );
    assert_eq!(
        desk_record(pair, &first.request_id)?.state,
        AgentCreationState::AuthorizationPending
    );

    let accepted =
        apply_decision(&store, vault.as_ref(), &first.request_id, &decision, &key, at_decision)?;
    assert_eq!(accepted.state, AgentCreationState::Authorized, "the genuine decision authorizes");
    Ok(())
}

#[test]
fn only_the_plan_primary_device_can_sign_a_decision() -> TestResult {
    let mut pair = pair("binding-signer")?;
    signer_case(&mut pair)
}

/// The secondary desktop cannot approve (client refusal `creation_not_primary`). A decision signed
/// for a different owner, device or epoch than the plan's primary is refused by the signing itself;
/// the plan's own primary is accepted with the same armed approval.
fn signer_case(pair: &mut Pair) -> TestResult {
    let vault = vault_of(&pair.laptop.client)?;
    let at = now()?;
    let record = desk_create(pair, vault.as_ref(), at)?;
    let refused = pair.laptop.client.agent_creation_decide(
        vault.as_ref(),
        &decide_body(&record.request_id, &record.request_hash, Some(true)),
        at,
    );
    assert!(
        matches!(refused, Err(SdkError::AgentCreationRefused("creation_not_primary"))),
        "the secondary never approves: {refused:?}"
    );
    let plan_bytes = record.plan_bytes()?;
    let plan = decode_register_plan(&plan_bytes)?;
    let phone_root = root_of(&pair.phone)?;
    let fixture = pair.phone.client.native_bus_fixture.as_ref().ok_or("test: the phone fixture")?;
    fixture.vault.arm_agent_decision(&record.request_hash)?;
    let mut wrong_owner = plan.human_primary.clone();
    wrong_owner.account_anchor = encode_base64url([0x71; 32]);
    let mut wrong_device = plan.human_primary.clone();
    wrong_device.device_id.push('x');
    let mut wrong_epoch = plan.human_primary.clone();
    wrong_epoch.device_epoch += 1;
    let desktop: DeviceRef = plan.desktop.clone();
    for signer in [&wrong_owner, &wrong_device, &wrong_epoch, &desktop] {
        let signed = primary_decision_as(&pair.phone, &phone_root, &plan_bytes, signer, at);
        assert!(signed.is_err(), "a decision for {signer:?} is not the plan's primary");
    }
    let primary =
        primary_decision_as(&pair.phone, &phone_root, &plan_bytes, &plan.human_primary, at);
    assert!(primary.is_ok(), "the plan's own primary signs with the same approval");
    Ok(())
}

#[test]
fn a_stale_human_head_refuses_the_commit_and_closes_the_request() -> TestResult {
    let mut pair = pair("binding-head")?;
    scenario(stale_head_case(&mut pair))
}

/// The plan names a human head that is not the current one. The commit refuses, the request
/// closes as `creation_primary_changed`, its pending items are deleted and no account exists.
async fn stale_head_case(pair: &mut Pair) -> TestResult {
    let vault = vault_of(&pair.laptop.client)?;
    let at = now()?;
    let record = desk_create(pair, vault.as_ref(), at)?;
    phone_decides(pair, &OwnRouter::new()?, &record, true, now()?).await?;
    let store = desk_store(pair)?;
    let approved = desk_record(pair, &record.request_id)?;
    let before = approved.vault_refs.clone();
    let mut plan = decode_register_plan(&approved.plan_bytes()?)?;
    assert_items_present(vault.as_ref(), &plan, &before);
    plan.human_head_hash = encode_base64url([0x72; 32]);
    let mut stale = approved.clone();
    stale.plan_b64 = encode_base64url(encode_register_plan(&plan)?);
    stale.request_hash = register_plan_hash(&plan)?;
    store.save(&stale)?;
    let human = pair.laptop.client.account_db()?.local_account_id.clone();
    let refused =
        commit_approved(&store, vault.as_ref(), &human, &record.request_id, &capable(), now()?);
    assert!(refused.is_err(), "a stale human head is not committed");
    let closed = store.load(&record.request_id)?.ok_or("test: the closed record")?;
    assert_eq!(closed.state, AgentCreationState::Refused);
    assert_eq!(closed.failure, Some(AgentFailure::CreationPrimaryChanged));
    assert_items_gone(vault.as_ref(), &plan, &before, &closed);
    let agent_id = record.account_id.clone().ok_or("test: the request reserves its account")?;
    assert_no_account(&root_of(&pair.laptop)?, &agent_id, now()?);
    Ok(())
}

#[test]
fn commit_without_the_agent_custody_capability_has_no_effect() -> TestResult {
    let mut pair = pair("binding-capability")?;
    scenario(capability_case(&mut pair))
}

/// The selected node does not advertise `agent_custody_authorization_v1` (or advertises another
/// name). The commit is a typed unsupported refusal before any write: the request stays
/// `authorized` and no agent account exists.
async fn capability_case(pair: &mut Pair) -> TestResult {
    let vault = vault_of(&pair.laptop.client)?;
    let at = now()?;
    let record = desk_create(pair, vault.as_ref(), at)?;
    phone_decides(pair, &OwnRouter::new()?, &record, true, now()?).await?;
    let store = desk_store(pair)?;
    let human = pair.laptop.client.account_db()?.local_account_id.clone();
    let root = root_of(&pair.laptop)?;
    let agent_id = record.account_id.clone().ok_or("test: the request reserves its account")?;
    let empty: Vec<String> = Vec::new();
    let other = vec!["agent_custody_authorization_v0".to_owned()];
    for advertised in [&empty, &other] {
        assert!(require_agent_custody_authorization(advertised).is_err());
        let refused =
            commit_approved(&store, vault.as_ref(), &human, &record.request_id, advertised, now()?);
        assert!(matches!(refused, Err(SdkError::AgentCustodyUnsupported)), "{refused:?}");
        assert_eq!(desk_record(pair, &record.request_id)?.state, AgentCreationState::Authorized);
        assert_no_account(&root, &agent_id, now()?);
    }
    Ok(())
}

#[test]
fn a_plain_or_tampered_publication_is_refused_by_the_sdk_and_the_node() -> TestResult {
    let mut pair = pair("binding-node")?;
    scenario(node_case(&mut pair))
}

/// The committed agent account, reached through the real admission. A plain `Publish` of the
/// headless record is refused as authorization required (and refused locally by `first_action`
/// without a saved approval). Tampered `AgentPublish` actions are refused: a bad plan hash
/// (`InvalidInput`), a decision signed as if by the agent branch (`BindingRefused`), and an
/// expired decision (`InvalidInput`). Then the untouched action is admitted with a receipt.
async fn node_case(pair: &mut Pair) -> TestResult {
    let vault = vault_of(&pair.laptop.client)?;
    let phone_vault = vault_of(&pair.phone.client)?;
    let at = now()?;
    let record = desk_create(pair, vault.as_ref(), at)?;
    phone_decides(pair, &OwnRouter::new()?, &record, true, now()?).await?;
    let phone_root = root_of(&pair.phone)?;
    let phone_id = pair.phone.client.account_db()?.local_account_id.clone();
    let phone_device = pair.phone.client.owned_device_identity()?.device_id().to_owned();
    let laptop_root = root_of(&pair.laptop)?;
    let human = pair.laptop.client.account_db()?.local_account_id.clone();
    let agent_id = record.account_id.clone().ok_or("test: the request reserves its account")?;
    let plan = decode_register_plan(&record.plan_bytes()?)?;
    let node = TestNode::start(2, None).await?;
    node.publish_current(
        &phone_root,
        &phone_id,
        &phone_device,
        phone_vault,
        pair.phone.client.account_db()?,
    )
    .await?;
    commit_approved(
        &desk_store(pair)?,
        vault.as_ref(),
        &human,
        &record.request_id,
        &capable(),
        now()?,
    )?;
    let mut proof = CustodyConnection::connect_for_proof(
        node.config(&laptop_root, &agent_id, &plan.agent_device.device_id),
        vault.clone(),
    )
    .await?;
    let publication = proof.account().publication();
    assert!(matches!(
        first_action(PrincipalKind::HeadlessAi, None, &publication),
        Err(SdkError::CustodyNetwork(CustodyRefusal::AgentAuthorizationRequired))
    ));
    let plain_result = proof
        .prove(CustodyProofAction::Publish { publication: Box::new(publication.clone()) })
        .await;
    assert!(
        matches!(
            plain_result,
            Err(SdkError::CustodyNetwork(CustodyRefusal::AgentAuthorizationRequired))
        ),
        "the node refuses a plain publish of a headless record: {plain_result:?}"
    );
    let saved = load_publishing(&laptop_root, proof.account())?.ok_or("the saved approval")?;
    refuse_tampered(&mut proof, vault.as_ref(), &plan, &saved, &publication).await?;
    let admitted = proof.prove(saved.publish_action(&publication)).await?;
    let CustodyServerFrame::AgentPublished { receipt } = admitted else {
        return Err("test: the untouched action is admitted with a receipt".into());
    };
    assert_eq!(receipt.request_hash, register_plan_hash(&plan)?, "the receipt names the plan");
    drop(proof);
    node.finish().await
}

#[test]
fn remote_packets_cannot_confirm_by_themselves() -> TestResult {
    let mut pair = pair("binding-remote")?;
    remote_confirm_case(&mut pair)
}

/// A plan or a decision that carries its own `confirmed: true` is refused: the signed bodies are
/// strict, so the only approval is the primary's signature over the exact plan.
fn remote_confirm_case(pair: &mut Pair) -> TestResult {
    let vault = vault_of(&pair.laptop.client)?;
    let at = now()?;
    let record = desk_create(pair, vault.as_ref(), at)?;
    let plan_bytes = record.plan_bytes()?;
    let mut with_flag: serde_json::Value = serde_json::from_slice(&plan_bytes)?;
    with_flag["confirmed"] = true.into();
    let phone_store =
        store_of(&root_of(&pair.phone)?, &pair.phone.client.account_db()?.local_account_id)?;
    assert!(receive_plan(&phone_store, &serde_json::to_vec(&with_flag)?, at).is_err());
    assert!(phone_store.load(&record.request_id)?.is_none(), "the phone stores nothing");
    let hash = record.request_hash.clone();
    let fixture = pair.phone.client.native_bus_fixture.as_ref().ok_or("test: the phone fixture")?;
    fixture.vault.arm_agent_decision(&hash)?;
    let signed = primary_decision_as(
        &pair.phone,
        &root_of(&pair.phone)?,
        &plan_bytes,
        &decode_register_plan(&plan_bytes)?.human_primary,
        at,
    )?;
    let mut body_flag: serde_json::Value = serde_json::from_slice(&signed)?;
    body_flag["body"]["confirmed"] = true.into();
    let store = desk_store(pair)?;
    let key = primary_branch_public_key(
        pair.laptop.client.born_v3_account.as_deref().ok_or("test: the human record")?.record(),
        &decode_register_plan(&plan_bytes)?.human_primary,
        at,
    )?;
    assert!(
        apply_decision(
            &store,
            vault.as_ref(),
            &record.request_id,
            &serde_json::to_vec(&body_flag)?,
            &key,
            at
        )
        .is_err()
    );
    assert_eq!(
        desk_record(pair, &record.request_id)?.state,
        AgentCreationState::AuthorizationPending
    );
    Ok(())
}

/// Tampered `AgentPublish` actions, each refused by the real admission with its own code: a bad
/// plan hash (`InvalidInput`), a decision signed by the agent branch as if it were the primary's
/// (`BindingRefused`), and a decision whose expiry the node clock has passed (`InvalidInput`).
async fn refuse_tampered(
    proof: &mut CustodyConnection,
    vault: &dyn PrimaryVault,
    plan: &RegisterPlan,
    saved: &AgentPublishing,
    publication: &Publication,
) -> TestResult {
    let CustodyProofAction::AgentPublish {
        publication: pub_box,
        agent_profile,
        plan: plan_box,
        authorization,
    } = saved.publish_action(publication)
    else {
        return Err("test: the saved approval builds an AgentPublish".into());
    };
    let mut bad_hash = (*authorization).clone();
    bad_hash.body.request_hash = encode_base64url([0x21; 32]);
    let bad_hash_action = CustodyProofAction::AgentPublish {
        publication: pub_box.clone(),
        agent_profile: agent_profile.clone(),
        plan: plan_box.clone(),
        authorization: Box::new(bad_hash),
    };
    let refused = proof.prove(bad_hash_action).await;
    assert!(
        matches!(refused, Err(SdkError::CustodyNetwork(CustodyRefusal::InvalidInput))),
        "{refused:?}"
    );
    let (_, agent_credentials) =
        proof.account().credentials(vault, &plan.agent_device.device_id, now()?)?;
    let as_agent = ramflux_crypto::custody::sign_register_decision(
        &agent_credentials.signing,
        authorization.body.clone(),
    )?;
    let non_primary = CustodyProofAction::AgentPublish {
        publication: pub_box.clone(),
        agent_profile: agent_profile.clone(),
        plan: plan_box.clone(),
        authorization: Box::new(as_agent),
    };
    let refused = proof.prove(non_primary).await;
    assert!(
        matches!(refused, Err(SdkError::CustodyNetwork(CustodyRefusal::BindingRefused))),
        "{refused:?}"
    );
    {
        let _clock = FixedClock::set(i64::try_from(plan.expires_at + 1)?);
        let expired = proof
            .prove(CustodyProofAction::AgentPublish {
                publication: pub_box.clone(),
                agent_profile: agent_profile.clone(),
                plan: plan_box.clone(),
                authorization: authorization.clone(),
            })
            .await;
        assert!(
            matches!(expired, Err(SdkError::CustodyNetwork(CustodyRefusal::InvalidInput))),
            "{expired:?}"
        );
    }
    Ok(())
}

#[test]
fn headless_agent_reconnects_cleanly_after_layer_publish_and_refuses_tampered_receipt_or_primary()
-> TestResult {
    let mut pair = pair("headless-layer-reconnect")?;
    scenario(headless_layer_reconnect_case(&mut pair))
}

#[allow(clippy::too_many_lines)]
async fn headless_layer_reconnect_case(pair: &mut Pair) -> TestResult {
    let vault = vault_of(&pair.laptop.client)?;
    let phone_vault = vault_of(&pair.phone.client)?;
    let at = now()?;
    let record = desk_create(pair, vault.as_ref(), at)?;
    phone_decides(pair, &OwnRouter::new()?, &record, true, now()?).await?;
    let phone_root = root_of(&pair.phone)?;
    let phone_id = pair.phone.client.account_db()?.local_account_id.clone();
    let phone_device = pair.phone.client.owned_device_identity()?.device_id().to_owned();
    let laptop_root = root_of(&pair.laptop)?;
    let human = pair.laptop.client.account_db()?.local_account_id.clone();
    let agent_id = record.account_id.clone().ok_or("test: reserved agent account")?;
    let plan = decode_register_plan(&record.plan_bytes()?)?;
    let node = TestNode::start(4, None).await?;
    node.publish_current(
        &phone_root,
        &phone_id,
        &phone_device,
        phone_vault,
        pair.phone.client.account_db()?,
    )
    .await?;
    let store = desk_store(pair)?;
    commit_approved(&store, vault.as_ref(), &human, &record.request_id, &capable(), now()?)?;

    // 1. Initial birth registration: performs AgentPublish, saves verified receipt, marks Complete.
    let initial = CustodyConnection::connect(
        node.config(&laptop_root, &agent_id, &plan.agent_device.device_id),
        vault.clone(),
    )
    .await?;
    let h1_pub = initial.account().publication();
    assert_eq!(h1_pub.record.body.device_set_epoch, 4_294_967_297);
    assert!(initial.session().is_some());
    drop(initial);

    let completed = store.load(&record.request_id)?.ok_or("test: completed creation record")?;
    assert_eq!(completed.state, AgentCreationState::Complete);
    assert!(completed.receipt_b64.is_some());

    // Negative control 1: while publication.record still equals receipt.record_hash (H_1),
    // first_action keeps AgentPublish so idempotent receipt replay works unchanged.
    let born_h1 = crate::custody::load_account(&laptop_root, &agent_id, now()?)?;
    let saved = load_publishing(&laptop_root, &born_h1)?.ok_or("test: saved publishing")?;
    assert!(
        matches!(
            first_action(PrincipalKind::HeadlessAi, Some(&saved), &h1_pub)?,
            CustodyProofAction::AgentPublish { .. }
        ),
        "unchanged genesis record hash must keep AgentPublish for idempotent receipt replay"
    );

    // 2. Advance HeadlessAi record from H_1 (epoch 4294967297) to H_2 (epoch 4294967298) by
    // endorsing a layer-4 message_layer declaration and publishing H_2 to the node (exact h5 + vd2 state).
    let issued = now()?.max(born_h1.record().body.issued_at + 1);
    let cert_expiry = born_h1
        .record()
        .body
        .devices
        .iter()
        .find(|d| d.device_id == plan.agent_device.device_id)
        .and_then(|d| d.branch_certificate.as_ref())
        .ok_or("test: agent branch cert")?
        .body
        .expires_at;
    let (device_ref, branch) =
        born_h1.credentials(vault.as_ref(), &plan.agent_device.device_id, issued)?;
    let signed_layer = crate::custody::sign_layer_declaration(
        &branch.signing,
        device_ref,
        ramflux_protocol::message::registry::COMPILED_LAYER,
        1,
        issued,
        cert_expiry.min(issued + 600),
    )?;
    let agent_primary = born_h1.layer_primary(vault.as_ref())?;
    let record_h2 = agent_primary.endorse_device_layer(
        born_h1.verified(),
        &plan.agent_device.device_id,
        signed_layer,
        issued,
    )?;
    assert_eq!(record_h2.body.device_set_epoch, 4_294_967_298);
    let h2_pub = Publication { record: record_h2, compacted_ids: None };
    crate::custody::accept_publication(
        &laptop_root,
        &agent_id,
        &ramflux_protocol::custody::CustodyAuthority {
            publication: h2_pub.clone(),
            custodian_publication: born_h1.custodian_publication(&laptop_root, issued)?,
        },
        issued,
    )?;

    // Publish H_2 to the node while online (mirroring layer_publish courier before daemon restart).
    let mut layer_conn = CustodyConnection::connect_for_proof(
        node.config(&laptop_root, &agent_id, &plan.agent_device.device_id),
        vault.clone(),
    )
    .await?;
    let published_h2 = layer_conn
        .prove(CustodyProofAction::Publish { publication: Box::new(h2_pub.clone()) })
        .await?;
    assert!(matches!(published_h2, CustodyServerFrame::Published { .. }));
    drop(layer_conn);

    // Positive proof: first_action on H_2 selects ordinary Publish (not AgentPublish), and a full
    // CustodyConnection::connect after restart (where registration_fingerprint changed from H_1 to H_2)
    // establishes a live session without CustodyRefusal::IdempotencyConflict!
    let born_h2 = crate::custody::load_account(&laptop_root, &agent_id, issued)?;
    let saved_h2 = load_publishing(&laptop_root, &born_h2)?.ok_or("test: saved h2")?;
    assert!(
        matches!(
            first_action(PrincipalKind::HeadlessAi, Some(&saved_h2), &h2_pub)?,
            CustodyProofAction::Publish { .. }
        ),
        "post-layer-publish HeadlessAi reconnect under same primary/range must use Publish"
    );
    let reconnected = CustodyConnection::connect(
        node.config(&laptop_root, &agent_id, &plan.agent_device.device_id),
        vault.clone(),
    )
    .await?;
    assert!(
        reconnected.session().is_some(),
        "HeadlessAi daemon restart after layer publish must recover live custody session"
    );
    assert_eq!(reconnected.account().record().body.device_set_epoch, 4_294_967_298);
    drop(reconnected);

    // Negative control 2: unapproved change to primary_device_ref or range_index MUST fail closed!
    let mut altered_primary = h2_pub.clone();
    altered_primary.record.body.master_certificate.body.primary_device_ref.device_id.push('x');
    assert!(matches!(
        first_action(PrincipalKind::HeadlessAi, Some(&saved_h2), &altered_primary),
        Err(SdkError::CustodyNetwork(CustodyRefusal::AgentAuthorizationRequired))
    ));
    let mut altered_range = h2_pub.clone();
    altered_range.record.body.master_certificate.body.range_index += 1;
    assert!(matches!(
        first_action(PrincipalKind::HeadlessAi, Some(&saved_h2), &altered_range),
        Err(SdkError::CustodyNetwork(CustodyRefusal::AgentAuthorizationRequired))
    ));

    // Negative control 3: tampered receipt_b64 in AgentCreationRecord MUST fail closed!
    let mut tampered = store.load(&record.request_id)?.ok_or("test: record to tamper")?;
    tampered.receipt_b64 = Some(encode_base64url(b"{\"corrupt\":true}"));
    store.save(&tampered)?;
    let saved_tampered = load_publishing(&laptop_root, &born_h2)?.ok_or("test: tampered load")?;
    assert!(matches!(
        first_action(PrincipalKind::HeadlessAi, Some(&saved_tampered), &h2_pub),
        Err(SdkError::CustodySetupInvalid)
    ));

    node.finish().await
}
