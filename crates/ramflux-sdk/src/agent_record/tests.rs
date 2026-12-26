// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Unit tests of the agent record store and its creation (AGENT-IDENTITY-01 E2). The plan comes from
//! the real `begin` of the creation store (`custody/agent_creation/tests.rs` fixture); nothing is
//! stored by hand except the intent and the refused variants.
use super::edit::{create_from_plan, edit_record, retire};
use super::store::parse_cursor;
use super::{AgentIntent, AgentRecordStore};
use crate::SdkError;
use crate::agent_record::seed_for_test;
use crate::custody::agent_creation::AgentCreationStore;
use crate::custody::agent_creation::tests::{
    HUMAN, HumanFixture, begin_for_human, human_fixture_with,
};
use crate::custody::memory_vault::MemoryPrimaryVault;
use ramflux_protocol::custody::decode_register_plan;
use ramflux_protocol::message::{AgentAccessPolicy, AgentPersona};
use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn persona() -> AgentPersona {
    AgentPersona {
        name: "Support".into(),
        avatar: String::new(),
        responsibility: "answers questions".into(),
    }
}

fn owner_access() -> AgentAccessPolicy {
    AgentAccessPolicy {
        dm: "owner".into(),
        group_inviters: "owner".into(),
        allowed_humans: Vec::new(),
    }
}

/// A real plan of the human fixture, the agent record store beside its creation store, and the
/// fixture that owns the temporary root: the caller keeps it alive, or the store would recreate
/// directories inside a root that was already removed.
type Planned = (ramflux_protocol::custody::RegisterPlan, AgentRecordStore, HumanFixture);
fn planned() -> Result<Planned, Box<dyn std::error::Error>> {
    let fixture = human_fixture_with(Some(b"human data secret"))?;
    let root = fixture.root.0.to_path_buf();
    let store = AgentCreationStore::open(root, HUMAN)?;
    let desk = Arc::new(MemoryPrimaryVault::default());
    let outcome = begin_for_human(&fixture, &store, &desk, "req-record", None)?;
    let plan = decode_register_plan(&outcome.plan_bytes)?;
    Ok((plan, AgentRecordStore::at(store.agent_record_dir()), fixture))
}

#[test]
fn creation_writes_one_record_in_state_u_and_replays_the_first_identity() -> TestResult {
    let (plan, records, _fixture) = planned()?;
    let intent = AgentIntent::new(persona(), owner_access());
    let first = create_from_plan(&records, &plan, &intent)?;
    assert_eq!(first.lifecycle, "U", "the new agent is in state U");
    assert_eq!(
        first.custodian_anchor, plan.human_primary.account_anchor,
        "the custodian is the owner"
    );
    assert_eq!(first.role, "named");
    assert_eq!(first.persona, persona());
    assert_eq!(
        first.identity.author.as_ref().map(|author| author.device_id.as_str()),
        Some(plan.desktop.device_id.as_str()),
        "the desktop authored the record"
    );
    let replayed = create_from_plan(&records, &plan, &intent)?;
    assert_eq!(replayed.identity, first.identity, "a replay returns the stored identity");
    let loaded = records.load(&plan.agent_anchor)?.ok_or("the record is stored")?;
    assert_eq!(loaded, first, "the stored record reads back unchanged");
    Ok(())
}

#[test]
fn an_invalid_access_policy_or_persona_refuses_and_writes_nothing() -> TestResult {
    let (plan, records, _fixture) = planned()?;
    let mut bad_dm = owner_access();
    bad_dm.dm = "everyone".into();
    let refused = create_from_plan(&records, &plan, &AgentIntent::new(persona(), bad_dm));
    assert!(matches!(refused, Err(SdkError::AgentCreationRefused("access_policy_invalid"))));

    let mut no_name = persona();
    no_name.name = "  ".into();
    let refused = create_from_plan(&records, &plan, &AgentIntent::new(no_name, owner_access()));
    assert!(matches!(refused, Err(SdkError::AgentCreationRefused("persona_invalid"))));

    for reserved in ["catalog", "CATALOG", " main "] {
        let mut bad_name = persona();
        bad_name.name = reserved.into();
        let refused =
            create_from_plan(&records, &plan, &AgentIntent::new(bad_name, owner_access()));
        assert!(
            matches!(refused, Err(SdkError::AgentCreationRefused("field_invalid"))),
            "reserved persona name {reserved:?} must refuse with field_invalid"
        );
    }
    assert!(records.load(&plan.agent_anchor)?.is_none(), "no record after a refusal");
    Ok(())
}

#[test]
fn allowed_humans_need_allowlist_and_must_be_unique() -> TestResult {
    let mut access = owner_access();
    access.allowed_humans = vec!["human-one".into()];
    assert!(
        matches!(
            crate::agent_record::check_access(&access),
            Err(SdkError::AgentCreationRefused("access_policy_invalid"))
        ),
        "allowed humans without allowlist refuse"
    );
    access.dm = "allowlist".into();
    crate::agent_record::check_access(&access)?;
    access.allowed_humans = vec!["human-one".into(), "human-one".into()];
    assert!(
        matches!(
            crate::agent_record::check_access(&access),
            Err(SdkError::AgentCreationRefused("access_policy_invalid"))
        ),
        "a duplicate allowed human refuses"
    );
    Ok(())
}

#[test]
fn a_record_file_that_names_another_agent_is_refused() -> TestResult {
    let (plan, records, _fixture) = planned()?;
    create_from_plan(&records, &plan, &AgentIntent::new(persona(), owner_access()))?;
    let source = records.load(&plan.agent_anchor)?.ok_or("the record")?;
    // The record of one agent planted under another agent's file name.
    let other = "other-agent-anchor-0000000000000000000000";
    let path = records.dir_for_test().join(format!("{other}.json"));
    std::fs::write(&path, serde_json::to_vec(&source)?)?;
    assert!(
        matches!(records.load(other), Err(SdkError::CustodySetupInvalid)),
        "a file under another anchor's name refuses"
    );
    Ok(())
}

#[test]
fn watch_reads_changes_after_a_cursor_across_a_tombstone_and_refuses_bad_cursors() -> TestResult {
    let (plan, records, _fixture) = planned()?;
    let intent = AgentIntent::new(persona(), owner_access());
    let empty = records.changes(parse_cursor("")?)?;
    assert!(empty.records.is_empty() && empty.cursor == 0 && !empty.more, "no record, cursor zero");

    // Change 1: the created agent. Change 2: a second agent. Change 3: an edit of the first.
    let created = create_from_plan(&records, &plan, &intent)?;
    let from_start = records.changes(0)?;
    assert_eq!(from_start.records.len(), 1, "watch from empty sees the created agent");
    assert_eq!(from_start.cursor, 1, "the cursor is the head");
    assert_eq!(records.changes(from_start.cursor)?.records.len(), 0, "nothing after the head");
    seed_for_test(&records, &ramflux_protocol::encode_base64url([7_u8; 32]), &plan.desktop, 1)?;
    let edited =
        edit_record(&records, &plan.agent_anchor, &created.identity, &plan.desktop, 2, |r| {
            r.persona.name = "edited".into();
        })?;
    let after_edit = records.changes(from_start.cursor)?;
    assert_eq!(
        after_edit.records.len(),
        2,
        "the second agent and the edited first one are both changed"
    );
    assert_eq!(after_edit.cursor, 3, "the new cursor is the head");
    assert_eq!(edited.change_seq, 3, "the edit took the next sequence");

    // Change 4: the tombstone of the first agent is delivered as a change too.
    retire(&records, &plan.agent_anchor, &edited.identity, &plan.desktop, 3)?;
    let tombstone = records.changes(after_edit.cursor)?;
    assert_eq!(tombstone.records.len(), 1, "the tombstone is a change");
    assert_eq!(tombstone.records[0].lifecycle, "X", "and it names the retired state");
    assert_eq!(tombstone.cursor, 4);
    assert_eq!(records.changes(tombstone.cursor)?.records.len(), 0, "nothing after the tombstone");

    // A cursor above the head was never issued here: refused, the caller lists again.
    let future = records.changes(5);
    assert!(matches!(future, Err(SdkError::AgentCreationRefused("journal_cursor_invalid"))));

    // Only the canonical decimal form is a cursor.
    assert_eq!(parse_cursor("")?, 0);
    assert_eq!(parse_cursor("17")?, 17);
    for bad in ["007", "+7", "-1", "x1", "18446744073709551616", " 1"] {
        assert!(
            matches!(
                parse_cursor(bad),
                Err(SdkError::AgentCreationRefused("journal_cursor_invalid"))
            ),
            "{bad:?} is not a cursor"
        );
    }
    Ok(())
}

#[test]
fn a_retired_anchor_is_never_created_again_on_this_device() -> TestResult {
    let (plan, records, _fixture) = planned()?;
    let intent = AgentIntent::new(persona(), owner_access());
    let first = create_from_plan(&records, &plan, &intent)?;
    retire(&records, &plan.agent_anchor, &first.identity, &plan.desktop, 2)?;
    let again = create_from_plan(&records, &plan, &intent);
    assert!(
        matches!(again, Err(SdkError::AgentCreationRefused("agent_retired"))),
        "a replayed creation of a retired anchor refuses"
    );
    assert_eq!(records.load(&plan.agent_anchor)?.ok_or("the tombstone stays")?.lifecycle, "X");
    Ok(())
}

#[test]
fn voice_capability_replicates_across_sibling_devices_projects_to_wire_and_refuses_bad_presets()
-> TestResult {
    let (plan, records, fixture) = planned()?;
    let mut intent = AgentIntent::new(persona(), owner_access());
    intent.provider = Some("openai".into());
    intent.model = Some("gpt".into());
    intent.enabled = Some(true);
    intent.voice_enabled = Some(true);
    intent.voice_preset = Some("aura-warm-zh".into());

    // Positive control 1: creation stores voice_enabled + voice_preset and marks voice_call_capable.
    let created = create_from_plan(&records, &plan, &intent)?;
    assert_eq!(created.voice_enabled, Some(true));
    assert_eq!(created.voice_preset.as_deref(), Some("aura-warm-zh"));
    assert!(created.voice_call_capable());
    let wire = crate::agent_record::to_wire(&created);
    assert_eq!(wire.voice_call_capable, Some(true));
    assert_eq!(wire.config.as_ref().and_then(|c| c.voice_enabled), Some(true));
    assert_eq!(wire.config.as_ref().and_then(|c| c.voice_preset.as_deref()), Some("aura-warm-zh"));

    // Positive control 2: same-owner multi-device AgentMetadata replication preserves voice capability.
    let sibling_dir = fixture.root.0.to_path_buf().join("sibling-agent-records");
    let sibling_store = AgentRecordStore::at(sibling_dir);
    let packet = crate::agent_record::metadata_of(&created);
    assert_eq!(packet.voice_enabled, Some(true));
    assert_eq!(packet.voice_preset.as_deref(), Some("aura-warm-zh"));
    crate::agent_record::apply_metadata(
        &sibling_store,
        &plan.human_primary.account_anchor,
        &packet,
    )?
    .ok_or("sibling device must accept initial metadata")?;
    let applied = sibling_store
        .load(&plan.agent_anchor)?
        .ok_or("sibling device must persist replicated agent record")?;
    assert!(applied.voice_call_capable());
    assert_eq!(applied.voice_preset.as_deref(), Some("aura-warm-zh"));

    // Positive control 3: pausing (`enabled = Some(false)`) or retiring (`lifecycle = "X"`) drops voice_call_capable to false.
    let paused =
        edit_record(&records, &plan.agent_anchor, &created.identity, &plan.desktop, 2, |r| {
            r.enabled = Some(false);
        })?;
    assert!(!paused.voice_call_capable());
    assert_eq!(crate::agent_record::to_wire(&paused).voice_call_capable, Some(false));

    let reenabled =
        edit_record(&records, &plan.agent_anchor, &paused.identity, &plan.desktop, 3, |r| {
            r.enabled = Some(true);
        })?;
    assert!(reenabled.voice_call_capable());

    let retired = retire(&records, &plan.agent_anchor, &reenabled.identity, &plan.desktop, 4)?;
    assert!(!retired.voice_call_capable());

    // Negative control: invalid voice_preset characters or empty/oversized strings fail closed.
    for invalid in ["", "../escape", "voice with spaces", &"a".repeat(129)] {
        assert!(
            !crate::agent_record::config::voice_preset_ok(invalid),
            "invalid preset {invalid:?} must fail voice_preset_ok"
        );
    }
    let mut bad_record = created;
    bad_record.voice_preset = Some("../escape".into());
    assert!(
        matches!(super::check_record(&bad_record), Err(SdkError::CustodySetupInvalid)),
        "corrupted voice_preset on record must fail check_record"
    );
    Ok(())
}

#[test]
fn observe_verified_agent_profile_enforces_monotonic_profile_epoch_within_custody_head()
-> TestResult {
    use ramflux_crypto::custody::{
        GenesisInput, MasterKey, RecoveryPhrase, SelfSigningKey, create_genesis, verify_record,
    };
    use ramflux_protocol::{
        PrincipalKind,
        agent_profile::{AgentProfileV1, encode_agent_profile},
        custody::object_hash,
        domain, encode_base64url,
    };
    use zeroize::Zeroizing;

    const NOW: u64 = 1_700_000_000;
    let human_master = MasterKey::from_phrase(&RecoveryPhrase::from_entropy(&[10; 32])?)?;
    let human_primary = SelfSigningKey::from_vault_seed(&Zeroizing::new([12; 32]));
    let human_branch =
        ramflux_crypto::create_custody_device_branch("vector.example", "primary", 1, [13; 32]);
    let human_agree = ramflux_crypto::X25519KeyPair::from_seed([14; 32]);
    let human_env = create_genesis(
        &human_master,
        &human_primary,
        &human_branch,
        &human_agree,
        GenesisInput {
            principal_kind: PrincipalKind::Human,
            display_name: "Owner".into(),
            issued_at: NOW,
            master_cert_id: encode_base64url([5; 32]),
            branch_cert_id: encode_base64url([6; 32]),
            external_human_primary: None,
        },
    )?;
    let human = verify_record(&human_env, NOW, None, None)?;

    let agent_master = MasterKey::from_phrase(&RecoveryPhrase::from_entropy(&[20; 32])?)?;
    let agent_primary = SelfSigningKey::from_vault_seed(&Zeroizing::new([22; 32]));
    let agent_branch =
        ramflux_crypto::create_custody_device_branch("vector.example", "agent-1", 1, [23; 32]);
    let agent_agree = ramflux_crypto::X25519KeyPair::from_seed([24; 32]);
    let custodian_ref = human.envelope().body.master_certificate.body.primary_device_ref.clone();
    let agent_env = create_genesis(
        &agent_master,
        &agent_primary,
        &agent_branch,
        &agent_agree,
        GenesisInput {
            principal_kind: PrincipalKind::HeadlessAi,
            display_name: "Voice Agent".into(),
            issued_at: NOW,
            master_cert_id: encode_base64url([25; 32]),
            branch_cert_id: encode_base64url([26; 32]),
            external_human_primary: Some(custodian_ref.clone()),
        },
    )?;
    let agent = verify_record(&agent_env, NOW, None, Some(&human))?;
    let agent_anchor = agent.envelope().body.account_anchor.clone();
    let agent_hash = object_hash(agent.envelope())?;

    let mk_profile =
        |epoch: u64, voice_capable: bool| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let body = AgentProfileV1 {
                schema: domain::AGENT_PROFILE.into(),
                version: 1,
                agent_anchor: agent_anchor.clone(),
                agent_custody_hash: agent_hash.clone(),
                custodian_anchor: human.envelope().body.account_anchor.clone(),
                custodian_primary: custodian_ref.clone(),
                kind: "headless_ai".into(),
                profile_epoch: epoch,
                responsibility: "Voice bridge".into(),
                provider: "local".into(),
                model: "prx".into(),
                persona_version: 1,
                persona_hash: encode_base64url([7; 32]),
                voice_call_capable: Some(voice_capable),
            };
            let signed = agent_primary.sign_agent_profile(body, &agent, &human, NOW)?;
            Ok(encode_agent_profile(&signed)?)
        };

    let dir = tempfile::tempdir()?;
    let index = ramflux_storage::AccountIndex::open(dir.path())?;
    index.create_account("observer", &human.envelope().body.account_anchor)?;
    let key = ramflux_storage::AccountDbKey::derive("observer", b"observer-secret");
    let db = ramflux_storage::AccountDb::open(&index, "observer", &key)?;
    let mut client = crate::RamfluxClient::new();
    client.active_account_db = Some(db);

    // Epoch 2 (`voice_call_capable = false`) after Epoch 1 (`voice_call_capable = true`) advances cleanly.
    let p_epoch1 = mk_profile(1, true)?;
    let p_epoch2 = mk_profile(2, false)?;
    assert!(client.observe_verified_agent_profile(&p_epoch1, &agent, &human, NOW)?);
    assert!(client.principal_voice_call_capable("peer-agent", Some(&agent_anchor)));
    assert!(!client.observe_verified_agent_profile(&p_epoch2, &agent, &human, NOW)?);
    assert!(!client.principal_voice_call_capable("peer-agent", Some(&agent_anchor)));

    // Negative control: replaying older Epoch 1 (`voice_call_capable = true`) under the same
    // custody head MUST fail closed with `CustodySetupInvalid` and leave Epoch 2 intact (`false`)!
    let rollback = client.observe_verified_agent_profile(&p_epoch1, &agent, &human, NOW);
    assert!(
        matches!(rollback, Err(SdkError::CustodySetupInvalid)),
        "stale profile_epoch replay must fail closed with CustodySetupInvalid: {rollback:?}"
    );
    assert!(
        !client.principal_voice_call_capable("peer-agent", Some(&agent_anchor)),
        "failed stale replay must not resurrect voice_call_capable=true"
    );
    Ok(())
}
