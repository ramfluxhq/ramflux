// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Replication of the agent record between the two roots of one human (AGENT-IDENTITY-01 E3, E6,
//! `agent_record_metadata_sync`). Real: the phone and the paired desktop native fixtures with their
//! own record stores, the own-device outbox (`own_device_copy`), the real `RouterCore` between the
//! devices (`OwnRouter::route`), the own-device receive path and the apply rule by `EventOrder`.
//! Fixture: the initial `U` record is written on the desktop by `seed_for_test` (the completing
//! desktop writes it in E2); the other device gets its record only from the metadata packets.
//! Nothing sleeps: every change takes an explicit `now`. The fixture builders run their own
//! runtime, so each test builds the fixture first and runs only the routing on its own runtime.
use super::super::test_support::{OwnRouter, Pair, TestResult, now, pair};
use crate::SdkError;
use crate::agent_record::{StoredAgentRecord, metadata_of, seed_for_test};
use crate::client::RamfluxClient;
use ramflux_protocol::encode_base64url;
use ramflux_protocol::message::{AgentAccessPolicy, AgentPersona};

fn persona(name: &str) -> AgentPersona {
    AgentPersona {
        name: name.into(),
        avatar: String::new(),
        responsibility: "answers the owner's questions".into(),
    }
}

fn access(dm: &str) -> AgentAccessPolicy {
    AgentAccessPolicy { dm: dm.into(), group_inviters: "owner".into(), allowed_humans: Vec::new() }
}

/// The stored record of `agent` on the root of `client`.
fn stored(client: &RamfluxClient, agent: &str) -> TestResult<StoredAgentRecord> {
    client.agent_record_store()?.load(agent)?.ok_or_else(|| "test: the replica is missing".into())
}

/// Runs one routing scenario on its own current-thread runtime (the fixtures are built outside it).
fn on_runtime(scenario: impl std::future::Future<Output = TestResult>) -> TestResult {
    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(scenario)
}

#[test]
fn agent_record_metadata_sync_edits_reach_the_other_root_in_order() -> TestResult {
    let mut pair: Pair = pair("metadata-order")?;
    let router = OwnRouter::new()?;
    let agent = encode_base64url([8_u8; 32]);
    let at = now()?;
    let author = pair.laptop.client.own_device_ref()?;
    let seeded = seed_for_test(&pair.laptop.client.agent_record_store()?, &agent, &author, at)?;
    on_runtime(async {
        // The desktop changes the persona; the phone has no record yet and creates it from the packet.
        let first = pair.laptop.client.agent_persona_edit(
            &agent,
            &seeded.identity,
            persona("second"),
            Some(true),
            at,
        )?;
        router.route(&mut pair.laptop, &mut pair.phone, 1).await?;
        assert_eq!(stored(&pair.phone.client, &agent)?.persona.name, "second");
        assert_eq!(stored(&pair.phone.client, &agent)?.identity, first.identity);

        // The desktop then changes the access; the phone applies the newer identity.
        let second = pair.laptop.client.agent_access_set(
            &agent,
            &first.identity,
            access("contacts"),
            Some(true),
            at,
        )?;
        router.route(&mut pair.laptop, &mut pair.phone, 2).await?;
        assert_eq!(stored(&pair.phone.client, &agent)?.access.dm, "contacts");

        // The phone edits from the identity it holds, and the desktop applies it.
        let phone_base = stored(&pair.phone.client, &agent)?.identity;
        assert_eq!(phone_base, second.identity, "both roots hold the same identity");
        let reply = pair.phone.client.agent_persona_edit(
            &agent,
            &phone_base,
            persona("third"),
            Some(true),
            at,
        )?;
        router.route(&mut pair.phone, &mut pair.laptop, 3).await?;
        assert_eq!(stored(&pair.laptop.client, &agent)?.persona.name, "third");
        assert_eq!(stored(&pair.laptop.client, &agent)?.identity, reply.identity);
        Ok(())
    })
}

#[test]
fn agent_record_metadata_sync_refuses_stale_bases_bad_policy_and_unconfirmed_edits() -> TestResult {
    let mut pair: Pair = pair("metadata-refusals")?;
    let router = OwnRouter::new()?;
    let agent = encode_base64url([9_u8; 32]);
    let at = now()?;
    let author = pair.laptop.client.own_device_ref()?;
    let seeded = seed_for_test(&pair.laptop.client.agent_record_store()?, &agent, &author, at)?;
    on_runtime(async {
        let edited = pair.laptop.client.agent_persona_edit(
            &agent,
            &seeded.identity,
            persona("current"),
            Some(true),
            at,
        )?;
        router.route(&mut pair.laptop, &mut pair.phone, 1).await?;

        // The old identity no longer matches the stored one.
        let stale = pair.laptop.client.agent_persona_edit(
            &agent,
            &seeded.identity,
            persona("stale"),
            Some(true),
            at,
        );
        assert!(matches!(stale, Err(SdkError::AgentCreationRefused("stale_base"))), "stale base");
        // A policy outside the closed shapes is refused and nothing is written.
        let invalid = pair.laptop.client.agent_access_set(
            &agent,
            &edited.identity,
            access("everyone"),
            Some(true),
            at,
        );
        assert!(
            matches!(invalid, Err(SdkError::AgentCreationRefused("access_policy_invalid"))),
            "invalid access"
        );
        // Without a confirmation nothing is written either.
        let unconfirmed = pair.laptop.client.agent_persona_edit(
            &agent,
            &edited.identity,
            persona("unconfirmed"),
            None,
            at,
        );
        assert!(
            matches!(unconfirmed, Err(SdkError::AgentCreationRefused("confirmation_required"))),
            "unconfirmed"
        );
        assert_eq!(stored(&pair.laptop.client, &agent)?.persona.name, "current");
        assert_eq!(stored(&pair.phone.client, &agent)?.persona.name, "current");
        Ok(())
    })
}

#[test]
fn agent_record_metadata_sync_retirement_is_final_on_both_roots() -> TestResult {
    let mut pair: Pair = pair("metadata-retire")?;
    let router = OwnRouter::new()?;
    let agent = encode_base64url([10_u8; 32]);
    let at = now()?;
    let author = pair.laptop.client.own_device_ref()?;
    let seeded = seed_for_test(&pair.laptop.client.agent_record_store()?, &agent, &author, at)?;
    on_runtime(async {
        let edited = pair.laptop.client.agent_persona_edit(
            &agent,
            &seeded.identity,
            persona("before retirement"),
            Some(true),
            at,
        )?;
        router.route(&mut pair.laptop, &mut pair.phone, 1).await?;
        let older = metadata_of(&edited);

        let retired = pair.laptop.client.agent_retire(&agent, &edited.identity, Some(true), at)?;
        assert_eq!(retired.lifecycle, "X", "the desktop retires the identity");
        router.route(&mut pair.laptop, &mut pair.phone, 2).await?;
        assert_eq!(stored(&pair.phone.client, &agent)?.lifecycle, "X", "the phone retires too");

        // A replayed older packet does not resurrect the identity.
        let replayed = pair.phone.client.receive_agent_metadata(&older)?;
        assert!(!replayed, "an older packet is ignored");
        assert_eq!(stored(&pair.phone.client, &agent)?.lifecycle, "X", "still retired");
        // A retired record refuses every later edit.
        let edit = pair.phone.client.agent_persona_edit(
            &agent,
            &retired.identity,
            persona("after"),
            Some(true),
            at,
        );
        assert!(matches!(edit, Err(SdkError::AgentCreationRefused("agent_retired"))), "retired");
        Ok(())
    })
}

#[test]
fn broadcast_own_agent_records_delivers_existing_record_to_newly_paired_sibling_and_marks_received_state()
-> TestResult {
    use crate::client::native_test_support::{
        bus::seed_pair,
        mls::ensure_own_cohort,
        people::{manifest_of, native_sibling},
    };

    let mut pair: Pair = pair("metadata-late-sibling")?;
    let router = OwnRouter::new()?;
    let agent = encode_base64url([11_u8; 32]);
    let at = now()?;
    let author = pair.laptop.client.own_device_ref()?;
    let dir = pair.laptop.client.agent_creation_store()?.agent_record_dir();
    let seeded = seed_for_test(&pair.laptop.client.agent_record_store()?, &agent, &author, at)?;

    // 1. Initial broadcast delivers the desktop-authored record to the existing primary phone.
    on_runtime(async {
        pair.laptop.client.broadcast_own_agent_records(dir.clone(), at)?;
        router.route(&mut pair.laptop, &mut pair.phone, 1).await?;
        assert_eq!(stored(&pair.phone.client, &agent)?.identity, seeded.identity);
        let received_marker: Option<serde_json::Value> = pair
            .phone
            .client
            .account_db()?
            .load_actor_state(&format!("agent-record/received/{agent}"))?;
        assert!(
            received_marker.is_some(),
            "receive_agent_metadata must write actor-state wake marker for subscribers"
        );

        // Negative control: repeating broadcast with unchanged sibling set stages zero new packets.
        pair.laptop.client.broadcast_own_agent_records(dir.clone(), at)?;
        assert_eq!(crate::bus::own_device_copy::flush(&mut pair.laptop).await?, 0);
        Ok(())
    })?;

    // 2. Pair a third sibling device AFTER the initial broadcast already completed, and also verify
    // upgrade from a legacy bare-u64 broadcast stamp to per-sibling `BroadcastStamp::Audience`.
    let mut redmi = native_sibling(&mut pair.phone, "redmi-late-sibling", "redmi")?;
    let latest = manifest_of(&pair.phone)?;
    let pub_record = latest.custody.as_ref().ok_or("latest custody publication")?;
    let laptop_root = pair
        .laptop
        .client
        .native_bus_fixture
        .as_ref()
        .ok_or("laptop native fixture")?
        .root
        .0
        .clone();
    let laptop_account_id = pair.laptop.client.account_db()?.local_account_id.clone();
    crate::custody::accept_publication(
        &laptop_root,
        &laptop_account_id,
        &ramflux_protocol::custody::CustodyAuthority {
            publication: pub_record.publication.clone(),
            custodian_publication: pub_record.custodian_publication.clone(),
        },
        at,
    )?;
    for holder in [&pair.phone, &pair.laptop, &redmi] {
        holder.client.persist_observed_identity_directory_now(&latest)?;
    }
    ensure_own_cohort(&pair.laptop.client, &[&pair.phone.client, &redmi.client])?;
    seed_pair(&pair.laptop.client, &redmi.client)?;

    // First verify incremental delivery from the `BroadcastStamp::Audience` written in step 1
    // sends ONLY to `redmi` (1 packet, not 2).
    on_runtime(async {
        pair.laptop.client.broadcast_own_agent_records(dir.clone(), at)?;
        router.route(&mut pair.laptop, &mut redmi, 2).await?;
        assert_eq!(
            stored(&redmi.client, &agent)?.persona.name,
            seeded.persona.name,
            "newly paired sibling must receive existing StoredAgentRecord"
        );
        assert_eq!(stored(&redmi.client, &agent)?.identity, seeded.identity);
        assert_eq!(crate::bus::own_device_copy::flush(&mut pair.laptop).await?, 0);

        // Also verify upgrade from a legacy numeric u64 stamp when `change_seq` advances.
        let edited = pair.laptop.client.agent_persona_edit(
            &agent,
            &seeded.identity,
            persona("v2"),
            Some(true),
            at,
        )?;
        let _ = crate::bus::own_device_copy::flush(&mut pair.laptop).await?;
        pair.laptop
            .client
            .account_db()?
            .persist_actor_state(&format!("agent-record/broadcast/{agent}"), &edited.change_seq)?;
        pair.laptop.client.broadcast_own_agent_records(dir, at)?;
        let stamp: serde_json::Value = pair
            .laptop
            .client
            .account_db()?
            .load_actor_state(&format!("agent-record/broadcast/{agent}"))?
            .ok_or("upgraded BroadcastStamp")?;
        assert_eq!(
            stamp.get("change_seq").and_then(serde_json::Value::as_u64),
            Some(edited.change_seq)
        );
        assert_eq!(
            stamp.get("siblings").and_then(serde_json::Value::as_array).map(Vec::len),
            Some(2),
            "legacy u64 stamp must upgrade to Audience covering both active siblings"
        );
        Ok(())
    })
}
