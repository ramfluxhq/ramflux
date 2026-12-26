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

#[test]
fn agent_set_voice_fans_out_per_sibling_resigns_profile_preserves_creation_record_and_verifies_avatar_delivery()
-> TestResult {
    use super::super::test_support::{DesktopSteps, TestNode, root_of, store_of, vault_of};
    use super::primary_phone::complete_agent;
    use crate::custody::{PrimaryVault, load_data_account};
    use ramflux_crypto::RootQualifiedDeviceRef;
    use ramflux_protocol::custody::{CustodyManifest, decode_register_plan};
    use std::sync::Arc;

    let mut pair: Pair = pair("voice-profile-fanout")?;
    on_runtime(crate::bus::credentials::contract_tests::deadline(Box::pin(async {
        let laptop_root = root_of(&pair.laptop)?;
        let laptop_id = pair.laptop.client.account_db()?.local_account_id.clone();
        let desk_vault: Arc<dyn PrimaryVault> = vault_of(&pair.laptop.client)?;
        let node = TestNode::start(2, None).await?;
        let mut steps = DesktopSteps {
            node: &node,
            root: &laptop_root,
            human: &laptop_id,
            vault: desk_vault.clone(),
            connections: Vec::new(),
        };
        let (agent_id, complete, router) = complete_agent(&mut pair, &node, &mut steps).await?;
        let original_profile_b64 = complete
            .profile_b64
            .clone()
            .ok_or("test: completed agent creation must carry profile_b64")?;
        let plan = decode_register_plan(&complete.plan_bytes()?)?;
        let agent_anchor = plan.agent_anchor.clone();
        let at = now()?;

        let agent_loaded = load_data_account(&laptop_root, &agent_id, at)?;
        let agent_source = RootQualifiedDeviceRef::from_custody_record(
            agent_loaded.verified(),
            &plan.agent_device.device_id,
        )?;
        let human_pub = pair
            .phone
            .client
            .born_v3_account
            .as_ref()
            .ok_or("test: phone born account")?
            .publication();
        let agent_manifest = CustodyManifest {
            publication: agent_loaded.publication(),
            custodian_publication: Some(human_pub),
            devices: Vec::new(),
        };
        pair.phone.client.observe_custody_manifest(&agent_manifest, &agent_anchor, at)?;
        let laptop_source = pair.laptop.client.owned_device_identity()?;

        let (profile_v2, profile_v3) = exercise_sibling_voice_fanout_and_resign(
            &mut pair,
            &router,
            desk_vault.as_ref(),
            &agent_anchor,
            &agent_id,
            at,
        )
        .await?;

        let reloaded_creation = store_of(&laptop_root, &laptop_id)?
            .load(&complete.request_id)?
            .ok_or("test: creation record must still exist")?;
        assert_eq!(
            reloaded_creation.profile_b64.as_deref(),
            Some(original_profile_b64.as_str()),
            "resign_and_stage_agent_profile must never overwrite AgentCreationRecord.profile_b64"
        );

        verify_external_contact_profile_fanout_and_replay(&ExternalProfileCheck {
            agent_manifest: &agent_manifest,
            agent_anchor: &agent_anchor,
            agent_source: &agent_source,
            laptop_source: &laptop_source,
            profile_v2: &profile_v2,
            profile_v3: &profile_v3,
            at,
        })
        .await?;

        verify_warm_256_backlog_startup_self_heal(
            &mut pair,
            &router,
            desk_vault.as_ref(),
            &agent_anchor,
            at + 10,
        )
        .await?;

        drop(steps);
        node.finish().await
    })))
}

async fn exercise_sibling_voice_fanout_and_resign(
    pair: &mut Pair,
    router: &OwnRouter,
    desk_vault: &dyn crate::custody::PrimaryVault,
    agent_anchor: &str,
    agent_id: &str,
    at: u64,
) -> TestResult<(Vec<u8>, Vec<u8>)> {
    use super::super::test_support::root_of;
    use ramflux_protocol::agent_profile::decode_agent_profile;

    let laptop_root = root_of(&pair.laptop)?;
    let seeded_rec = pair.laptop.client.agent_record_get(agent_anchor)?;
    let author = pair.laptop.client.own_device_ref()?;
    crate::agent_record::edit_record(
        &pair.laptop.client.agent_record_store()?,
        agent_anchor,
        &seeded_rec.identity,
        &author,
        at,
        |r| {
            r.provider = Some("local".into());
            r.model = Some("prx".into());
            r.enabled = Some(true);
        },
    )?;

    let enabled_rec = pair.laptop.client.agent_set_voice(
        agent_anchor,
        Some(true),
        Some(Some("aura-warm".into())),
        at,
    )?;
    assert!(enabled_rec.voice_call_capable());
    router.route(&mut pair.laptop, &mut pair.phone, 10).await?;
    assert!(stored(&pair.phone.client, agent_anchor)?.voice_call_capable());
    assert!(pair.phone.client.principal_voice_call_capable(agent_anchor, Some(agent_anchor)));

    let profile_v2 = pair
        .laptop
        .client
        .resign_and_stage_agent_profile(desk_vault, &enabled_rec, at)?
        .ok_or("test: resign_and_stage_agent_profile must sign epoch 2")?;
    let decoded_v2 = decode_agent_profile(&profile_v2)?;
    assert_eq!(decoded_v2.body.profile_epoch, 2);
    assert_eq!(decoded_v2.body.voice_call_capable, Some(true));
    let published_path = laptop_root
        .join("custody_accounts")
        .join(agent_id)
        .join(crate::client::agent_record_sync::PUBLISHED_AGENT_PROFILE_FILE);
    assert_eq!(std::fs::read(&published_path)?, profile_v2);

    router.route(&mut pair.laptop, &mut pair.phone, 11).await?;
    let phone_profile_bytes: Vec<u8> = pair
        .phone
        .client
        .account_db()?
        .load_actor_state(&format!("identity/agent-profile/{agent_anchor}"))?
        .ok_or("test: phone must receive signed AgentProfileEnvelope over own Control::Avatar")?;
    assert_eq!(decode_agent_profile(&phone_profile_bytes)?.body.profile_epoch, 2);

    let disabled_rec =
        pair.laptop.client.agent_set_voice(agent_anchor, Some(false), None, at + 1)?;
    assert!(!disabled_rec.voice_call_capable());
    router.route(&mut pair.laptop, &mut pair.phone, 12).await?;

    let profile_v3 = pair
        .laptop
        .client
        .resign_and_stage_agent_profile(desk_vault, &disabled_rec, at + 1)?
        .ok_or("test: resign_and_stage_agent_profile must sign epoch 3")?;
    assert_eq!(decode_agent_profile(&profile_v3)?.body.profile_epoch, 3);
    router.route(&mut pair.laptop, &mut pair.phone, 13).await?;
    assert!(!pair.phone.client.principal_voice_call_capable(agent_anchor, Some(agent_anchor)));
    let phone_profile_v3: Vec<u8> = pair
        .phone
        .client
        .account_db()?
        .load_actor_state(&format!("identity/agent-profile/{agent_anchor}"))?
        .ok_or("test: phone must store epoch 3 profile")?;
    assert_eq!(decode_agent_profile(&phone_profile_v3)?.body.profile_epoch, 3);
    Ok((profile_v2, profile_v3))
}

struct ExternalProfileCheck<'a> {
    agent_manifest: &'a ramflux_protocol::custody::CustodyManifest,
    agent_anchor: &'a str,
    agent_source: &'a ramflux_crypto::RootQualifiedDeviceRef,
    laptop_source: &'a ramflux_crypto::RootQualifiedDeviceRef,
    profile_v2: &'a [u8],
    profile_v3: &'a [u8],
    at: u64,
}

async fn verify_external_contact_profile_fanout_and_replay(
    check: &ExternalProfileCheck<'_>,
) -> TestResult {
    use crate::client::native_test_support::Fixture;

    let bob = Box::pin(Fixture::new("voice-external-contact-bob")).await?;
    bob.client.observe_custody_manifest(check.agent_manifest, check.agent_anchor, check.at)?;
    let bob_anchor = bob.client.own_account_anchor()?;
    bob.client.account_db()?.establish_friend_link(
        &format!("link-bob-{}", check.agent_anchor),
        &bob_anchor,
        check.agent_anchor,
    )?;

    let mallory = Box::pin(Fixture::new("voice-unauthorized-mallory")).await?;
    let mallory_source = mallory.client.owned_device_identity()?;

    bob.client.apply_signed_agent_profile_from(&mallory_source, check.profile_v2)?;
    assert!(!bob.client.principal_voice_call_capable(check.agent_anchor, Some(check.agent_anchor)));
    bob.client.apply_signed_agent_profile_from(check.laptop_source, check.profile_v2)?;
    assert!(!bob.client.principal_voice_call_capable(check.agent_anchor, Some(check.agent_anchor)));

    bob.client.apply_signed_agent_profile_from(check.agent_source, check.profile_v2)?;
    assert!(bob.client.principal_voice_call_capable(check.agent_anchor, Some(check.agent_anchor)));
    bob.client.apply_signed_agent_profile_from(check.agent_source, check.profile_v3)?;
    assert!(!bob.client.principal_voice_call_capable(check.agent_anchor, Some(check.agent_anchor)));

    let stale_replay =
        bob.client.apply_signed_agent_profile_from(check.agent_source, check.profile_v2);
    assert!(matches!(stale_replay, Err(SdkError::InboundRejected(_))));
    assert!(!bob.client.principal_voice_call_capable(check.agent_anchor, Some(check.agent_anchor)));
    Ok(())
}

fn reset_warm_targeted_rows_and_stamps(client: &RamfluxClient, agent_anchor: &str) -> TestResult {
    use crate::bus::own_device_copy::MAX_PENDING;

    let laptop_db = client.account_db()?;
    for key in laptop_db.actor_state_keys("own-device/send/")? {
        if !key.is_empty()
            && laptop_db.own_copy_actor_usage("own-device/send/")?.0 > u64::from(MAX_PENDING)
        {
            let val: serde_json::Value = laptop_db.load_actor_state(&key)?.unwrap_or_default();
            if val.get("audience").is_some_and(|aud| !aud.is_null()) {
                if let Some(cid) =
                    val.get("intent").and_then(|i| i.get("copy_id")).and_then(|c| c.as_str())
                {
                    laptop_db.remove_actor_state(&format!("own-device/status/{cid}"))?;
                }
                laptop_db.remove_actor_state(&key)?;
            }
        }
    }
    laptop_db.remove_actor_state(&format!("agent-record/broadcast/{agent_anchor}"))?;
    laptop_db.remove_actor_state(&format!("agent-profile/copy-broadcast/{agent_anchor}"))?;
    for key in
        laptop_db.actor_state_keys(&format!("agent-profile/copy-broadcast/{agent_anchor}/"))?
    {
        laptop_db.remove_actor_state(&key)?;
    }
    assert_eq!(laptop_db.own_copy_actor_usage("own-device/send/")?.0, u64::from(MAX_PENDING));
    Ok(())
}

async fn verify_warm_256_backlog_startup_self_heal(
    pair: &mut Pair,
    router: &OwnRouter,
    desk_vault: &dyn crate::custody::PrimaryVault,
    agent_anchor: &str,
    at: u64,
) -> TestResult {
    use crate::bus::own_device_copy::{self, MAX_PENDING};
    use crate::client::own_device_copy::{OwnMessageInput, OwnPayloadKind};
    use ramflux_protocol::agent_profile::decode_agent_profile;

    let laptop_db = pair.laptop.client.account_db()?;
    for key in laptop_db.actor_state_keys("own-device/send/")? {
        laptop_db.remove_actor_state(&key)?;
    }
    let backlog_ts = i64::try_from(at)?;
    for slot in 0..MAX_PENDING {
        let id = format!("warm-offline-backlog-{slot}");
        own_device_copy::stage(
            &pair.laptop.client,
            OwnMessageInput {
                payload_kind: OwnPayloadKind::RawInner,
                id: &id,
                created_at: backlog_ts - 10,
                conversation: "dm:dZJZneH8KvI1gUEhTdk_GFxprXrAMZGXppGU8nEXBI4",
                body: b"historical-offline-sibling-packet",
            },
            None,
        )?;
        let key = own_device_copy::send_key(&pair.laptop.client, &id)?;
        own_device_copy::mark_key_sealed_for_test(&pair.laptop.client, &key)?;
    }
    assert!(!own_device_copy::has_stage_headroom(&pair.laptop.client)?);
    assert!(
        !pair.phone.client.principal_voice_call_capable(agent_anchor, Some(agent_anchor)),
        "negative baseline: secondary phone starts with voice_call_capable=false from epoch 3"
    );

    let current = pair.laptop.client.agent_record_get(agent_anchor)?;
    let author = pair.laptop.client.own_device_ref()?;
    let warm_rec = crate::agent_record::edit_record(
        &pair.laptop.client.agent_record_store()?,
        agent_anchor,
        &current.identity,
        &author,
        at,
        |r| {
            r.voice_enabled = Some(true);
            r.voice_preset = Some("aura-warm".into());
        },
    )?;
    let _ = pair
        .laptop
        .client
        .resign_and_stage_agent_profile(desk_vault, &warm_rec, at)?
        .ok_or("test: resign_and_stage_agent_profile must sign epoch 4")?;
    reset_warm_targeted_rows_and_stamps(&pair.laptop.client, agent_anchor)?;

    let record_dir = pair.laptop.client.agent_creation_store()?.agent_record_dir();
    let staged = pair.laptop.client.broadcast_own_agent_records(record_dir, at + 1)?;
    assert_eq!(
        staged, 2,
        "warm-startup reconciliation must stage both AgentMetadata and Control::Avatar into targeted headroom"
    );
    router.route_next_due(&mut pair.laptop, &mut pair.phone, 40).await?;
    router.route_next_due(&mut pair.laptop, &mut pair.phone, 41).await?;
    assert_eq!(
        pair.laptop.client.account_db()?.own_copy_actor_usage("own-device/send/")?.0,
        u64::from(MAX_PENDING),
        "all 256 sealed offline-sibling rows remain queued while both prioritized targeted controls completed in 2 passes"
    );

    assert!(stored(&pair.phone.client, agent_anchor)?.voice_call_capable());
    assert!(pair.phone.client.principal_voice_call_capable(agent_anchor, Some(agent_anchor)));
    let phone_profile_v4: Vec<u8> = pair
        .phone
        .client
        .account_db()?
        .load_actor_state(&format!("identity/agent-profile/{agent_anchor}"))?
        .ok_or("test: phone must store warm-healed epoch 4 profile")?;
    assert_eq!(decode_agent_profile(&phone_profile_v4)?.body.profile_epoch, 4);
    Ok(())
}
