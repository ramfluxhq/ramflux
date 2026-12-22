// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Same-root task replicas retain exact carriers, pins, and committed single-use decisions.
use super::*;
use crate::prekey::SdkDeviceManifestResponse;
pub(crate) fn manifest(c: &RamfluxClient) -> Result<SdkDeviceManifestResponse, SdkError> {
    c.native_bus_fixture
        .as_ref()
        .map(|material| material.manifest.clone())
        .ok_or(SdkError::CustodySetupInvalid)
}
pub(super) fn manifests(f: &Fixture) -> Result<(), SdkError> {
    for owner in [&f.human, &f.agent] {
        let m = manifest(owner)?;
        for local in [&f.human, &f.agent] {
            local.persist_observed_identity_directory_now(&m)?;
        }
    }
    Ok(())
}
#[tokio::test(flavor = "current_thread")]
async fn own_device_task_history_replays_verified_carriers_and_committed_decisions_idempotently()
-> TestResult {
    crate::client::native_test_support::watchdog::within(async {

    let mut f = Fixture::new()?;
    manifests(&f)?;
    decisions::open(&f, "task")?;
    decisions::store(&f, &decisions::grant(&f)?)?;
    let intent = sign(
        &f.human,
        "thread",
        "intent",
        TaskEventBody::Resolve(decisions::resolution(
            "task",
            ramflux_protocol::TaskDecision::Resume,
        )),
    )?;
    assert!(project(&f.agent, &intent)?.accepted);
    let sibling = sibling(&mut f.agent, "agent2", "agent2-device").await?;
    let packets = f.agent.own_task_packets("agent2-device")?;
    assert_eq!(packets.len(), 1);
    sibling.import_own_task_packets(&packets)?;
    assert_eq!(sibling.task_get(Some("thread"), "task")?["version"], 3);
    assert_eq!(sibling.task_history("thread", "task")?.events.len(), 3);
    for accepted in &sibling.task_history("thread", "task")?.events {
        let message = super::super::timeline_id(&accepted.carrier)?;
        let metadata =
            sibling.task_message_metadata("thread", &message)?.ok_or("task row metadata")?;
        assert_eq!(metadata["content_type"], "task");
        assert_eq!(metadata["task_id"], "task");
        assert!(
            sibling.direct_message_by_id(&message)?.is_none(),
            "native history must not manufacture a fallback timeline row; raw Inner history owns canonical messages"
        );
    }

    sibling.import_own_task_packets(&packets)?;
    assert_eq!(sibling.task_history("thread", "task")?.events.len(), 3);
    let key = f
        .agent
        .task_history("thread", "task")?
        .events
        .last()
        .and_then(|e| e.decision_certificate.as_ref())
        .ok_or("certificate")?
        .decision_key
        .clone();
    assert!(sibling.account_db()?.load_actor_state::<serde_json::Value>(&key)?.is_some());
    assert_eq!(
        sibling.account_db()?.task_state_usage("task/forward/")?.0,
        0,
        "imported snapshots must not echo"
    );
    drop(sibling);
    Ok(())
    }).await?
}
#[tokio::test(flavor = "current_thread")]
async fn own_device_history_pages_fit_the_transport_budget_and_require_the_causal_prefix()
-> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        let mut f = Fixture::new()?;
        manifests(&f)?;
        assert!(
            project(&f.agent, &sign(&f.human, "thread", "start", start("task", "thread"))?)?
                .accepted
        );
        for version in 2..=25 {
            let c = sign(
                &f.agent,
                "thread",
                &format!("update-{version}"),
                TaskEventBody::Update(TaskUpdate {
                    result_summary: None,
                    task_id: "task".into(),
                    version,
                    state: TaskStatus::Running,
                    steps: (0..64)
                        .map(|i| TaskStep {
                            id: format!("step-{i}"),
                            title: "x".repeat(128),
                            state: TaskStatus::Running,
                            needs_me: None,
                        })
                        .collect(),
                    result_ref: None,
                }),
            )?;
            assert!(project(&f.agent, &c)?.accepted);
        }
        let history = f.agent.task_history("thread", "task")?;
        let last = &history.events.last().ok_or("history")?.carrier;
        let pages = f.agent.task_own_packets(last)?;
        assert!(pages.len() > 1);
        assert!(pages.iter().all(|p| p.len() <= super::super::MAX_DELIVERY_BYTES));
        let packets = f.agent.own_task_packets("agent2-device")?;
        let sibling = sibling(&mut f.agent, "agent2", "agent2-device").await?;
        sibling.import_own_task_packets(&packets[1..])?;
        assert_ne!(sibling.account_db()?.task_state_usage("task/import_skip/")?.0, 0);
        assert!(sibling.task_get(Some("thread"), "task")?.is_null());
        sibling.import_own_task_packets(&packets)?;
        assert_eq!(sibling.task_get(Some("thread"), "task")?["version"], 25);
        drop(sibling);
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn importing_old_verified_history_does_not_charge_eighty_events_as_new_peer_traffic()
-> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        let mut f = Fixture::new()?;
        manifests(&f)?;
        let first = sign(&f.human, "thread", "start", start("task", "thread"))?;
        let mut history = TaskHistory {
            events: Vec::new(),
            created_at: 1,
            updated_at: 80,
            ..TaskHistory::default()
        };
        for version in 1..=80 {
            let c = if version == 1 {
                first.clone()
            } else {
                sign(
                    &f.agent,
                    "thread",
                    &format!("update-{version}"),
                    TaskEventBody::Update(TaskUpdate {
                        result_summary: None,
                        task_id: "task".into(),
                        version,
                        state: TaskStatus::Running,
                        steps: Vec::new(),
                        result_ref: None,
                    }),
                )?
            };
            let public = f.agent.task_signer_key(&c.principal_id, &c.device_id)?;
            history.events.push(AcceptedEvent {
                carrier: c,
                public_key: public,
                actor_kind_verified: actor_kind_verified(&f.agent, "human", "human-device"),
                received_at: i64::try_from(version)?,
                decision_certificate: None,
                membership: None,
            });
        }
        assert_eq!(history.state()?.task().ok_or("task")?.version, 80);
        f.agent
            .account_db()?
            .persist_actor_state(&scoped("history", "thread", "task")?, &history)?;
        let packets = f.agent.own_task_packets("agent2-device")?;
        let sibling = sibling(&mut f.agent, "agent2", "agent2-device").await?;
        sibling.import_own_task_packets(&packets)?;
        assert_eq!(sibling.task_get(Some("thread"), "task")?["version"], 80);
        assert_eq!(sibling.account_db()?.task_state_usage("task/rate/")?.0, 0);
        drop(sibling);
        Ok(())
    })
    .await?
}

#[test]
fn own_device_snapshot_exports_task_packets_without_duplicate_transport_message_rows() -> TestResult
{
    let f = Fixture::new()?;
    manifests(&f)?;
    let c = sign(&f.human, "thread", "task-logical", start("task", "thread"))?;
    f.agent.send_direct_message("thread", "transport-row", "human-device", b"ciphertext")?;
    let outcome = f
        .agent
        .project_task_message(
            &Delivery {
                conversation: "thread",
                message: "transport-row",
                principal: "human",
                device: "human-device",
                at: 1,
            },
            &c.bytes()?,
        )?
        .ok_or("projection")?;
    assert!(outcome.accepted);
    f.agent.send_direct_message("thread", "ordinary-row", "human-device", b"ordinary")?;
    let packets = f.agent.own_task_packets("agent2-device")?;
    assert_eq!(packets.len(), 1);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn later_blocking_a_contact_does_not_reject_its_previously_committed_task_history()
-> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        let mut f = Fixture::new()?;
        manifests(&f)?;
        assert!(
            project(&f.agent, &sign(&f.human, "thread", "start", start("task", "thread"))?)?
                .accepted
        );
        f.agent.account_db()?.establish_friend_link("link", "agent", "human")?;
        f.agent.account_db()?.block_friend_link("link", crate::time::now_unix_timestamp())?;
        let packets = f.agent.own_task_packets("agent2-device")?;
        let sibling = sibling(&mut f.agent, "agent2", "agent2-device").await?;
        sibling.account_db()?.establish_friend_link("link", "agent", "human")?;
        sibling.account_db()?.block_friend_link("link", crate::time::now_unix_timestamp())?;
        sibling.import_own_task_packets(&packets)?;
        assert_eq!(sibling.task_get(Some("thread"), "task")?["requester"], "human");
        assert_eq!(sibling.account_db()?.friend_link("link")?.state, "blocked");
        let live = sign(&f.human, "thread", "new-task", start("new-task", "thread"))?;
        assert!(project(&sibling, &live).is_err());
        drop(sibling);
        Ok(())
    })
    .await?
}
#[tokio::test(flavor = "current_thread")]
async fn a_bad_own_task_item_is_recorded_and_does_not_block_other_histories() -> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        let mut f = Fixture::new()?;
        manifests(&f)?;
        assert!(
            project(&f.agent, &sign(&f.human, "thread", "start", start("task", "thread"))?)?
                .accepted
        );
        let packets = f.agent.own_task_packets("agent2-device")?;
        let mut bad = serde_json::to_value(&packets[0])?;
        bad["history"]["events"][0]["carrier"]["signature"] = json!("invalid");
        let bad = serde_json::from_value(bad)?;
        let sibling = sibling(&mut f.agent, "agent2", "agent2-device").await?;
        sibling.import_own_task_packets(&[bad, packets[0].clone()])?;
        assert_eq!(sibling.task_get(Some("thread"), "task")?["version"], 1);
        assert_eq!(sibling.account_db()?.task_state_usage("task/import_skip/")?.0, 1);
        drop(sibling);
        Ok(())
    })
    .await?
}
fn seed_legacy_terminal_histories(f: &Fixture, total: usize) -> Result<(), SdkError> {
    f.agent.account_db()?.write_transaction(|| {
        for index in 0..total {
            let id = format!("legacy-{index}");
            let events = [
                sign(&f.human, "thread", &format!("start-{index}"), start(&id, "thread"))?,
                sign(
                    &f.human,
                    "thread",
                    &format!("cancel-{index}"),
                    TaskEventBody::Cancel(ramflux_protocol::TaskCancel {
                        task_id: id.clone(),
                        base_revision: 1,
                    }),
                )?,
            ]
            .into_iter()
            .map(|c| {
                Ok(AcceptedEvent {
                    public_key: f.agent.task_signer_key(&c.principal_id, &c.device_id)?,
                    carrier: c,
                    actor_kind_verified: actor_kind_verified(&f.human, "human", "human-device"),
                    received_at: crate::time::now_unix_timestamp(),
                    decision_certificate: None,
                    membership: None,
                })
            })
            .collect::<Result<Vec<_>, SdkError>>()?;
            let history = TaskHistory {
                events,
                checkpoint: None,
                created_at: 1,
                updated_at: crate::time::now_unix_timestamp(),
            };
            f.agent
                .account_db()?
                .persist_actor_state(&scoped("history", "thread", &id)?, &history)?;
        }
        Ok(())
    })
}
#[tokio::test(flavor = "current_thread")]
async fn accounts_with_over_one_hundred_and_one_thousand_tasks_still_export_bounded_new_device_snapshots()
-> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        for total in [101, 1001] {
            let mut f = Fixture::new()?;
            manifests(&f)?;
            seed_legacy_terminal_histories(&f, total)?;
            f.agent.send_direct_message(
                "thread",
                "ordinary",
                "human-device",
                b"ordinary history",
            )?;
            let packets = f.agent.own_task_packets("agent2-device")?;
            let metadata = f.agent.generated_task_export_metadata("agent2-device")?;
            assert!(!packets.is_empty());
            assert!(packets.len() <= 100);
            assert!(serde_json::to_vec(&packets)?.len() <= 12 * 1024 * 1024);
            let sibling = sibling(&mut f.agent, "agent2", "agent2-device").await?;
            sibling.import_own_task_packets(&packets)?;
            assert_ne!(sibling.account_db()?.task_state_usage("task/view/")?.0, 0);
            if total == 1001 {
                assert!(metadata.truncated);
                assert!(metadata.next_cursor.is_some());
            }
            drop(sibling);
        }
        Ok(())
    })
    .await?
}

#[test]
fn task_export_pages_advance_independently_for_each_target_device() -> TestResult {
    let f = Fixture::new()?;
    manifests(&f)?;
    f.agent.account_db()?.write_transaction(|| {
        for index in 0..101 {
            let id = format!("export-{index}");
            let c = sign(&f.human, "thread", &id, start(&id, "thread"))?;
            let history = TaskHistory {
                events: vec![AcceptedEvent {
                    public_key: f.agent.task_signer_key(&c.principal_id, &c.device_id)?,
                    carrier: c,
                    actor_kind_verified: false,
                    received_at: 1,
                    decision_certificate: None,
                    membership: None,
                }],
                created_at: 1,
                updated_at: 1,
                ..TaskHistory::default()
            };
            f.agent
                .account_db()?
                .persist_actor_state(&scoped("history", "thread", &id)?, &history)?;
        }
        Ok::<_, SdkError>(())
    })?;
    let first_a = f.agent.own_task_packets("target-a")?;
    let first_b = f.agent.own_task_packets("target-b")?;
    assert_eq!(first_a.len(), 100);
    assert_eq!(serde_json::to_value(&first_a)?, serde_json::to_value(&first_b)?);
    let second_a = f.agent.own_task_packets("target-a")?;
    assert_eq!(second_a.len(), 1);
    assert_ne!(serde_json::to_value(&first_a[0])?, serde_json::to_value(&second_a[0])?);
    Ok(())
}

async fn eight_device_born_pq_human_and_hosted_agent()
-> crate::client::native_test_support::TestResult<(
    crate::client::native_test_support::Fixture,
    crate::client::native_test_support::Fixture,
    crate::client::native_test_support::Fixture,
    crate::client::native_test_support::Fixture,
)> {
    use crate::client::native_test_support::{Fixture as NativeFixture, Home};
    use crate::custody::agent_creation::test_agent::{
        AgentRequest, DESKTOP_DEVICE_ID, create_test_agent,
    };
    let mut human = NativeFixture::named("human-acc", "human", "primary").await?;
    for idx in 1..=2 {
        let dev = format!("revoked-{idx}");
        let _old = human.enroll_sibling(&format!("rev-acc-{idx}"), &dev).await?;
        let mut native = human.manifest.custody.as_ref().ok_or("human custody")?.clone();
        let signer = human.vault.primary_for_public_key(
            &native.publication.record.body.master_certificate.body.self_signing_public_key,
        )?;
        let now = crate::custody::network_now()?.max(native.publication.record.body.issued_at);
        let verified =
            ramflux_crypto::custody::verify_record(&native.publication.record, now, None, None)?;
        native.publication.record = signer.revoke_device(&verified, &dev, now)?;
        native.devices.retain(|entry| entry.device_ref.device_id != dev);
        crate::custody::accept_publication(
            &human.root.0,
            "human-acc",
            &ramflux_protocol::custody::CustodyAuthority {
                publication: native.publication.clone(),
                custodian_publication: None,
            },
            now,
        )?;
        human.client.initialize_born_v3_branch("primary", human.vault.clone()).await?;
        let updated = SdkDeviceManifestResponse::from_native((*native).clone())?;
        human.client.persist_observed_identity_directory_now(&updated)?;
        human.manifest = updated;
    }
    let mut desktop = human.enroll_sibling("desktop-acc", DESKTOP_DEVICE_ID).await?;
    for idx in 2..=5 {
        drop(human.enroll_sibling(&format!("sib-acc-{idx}"), &format!("human-dev-{idx}")).await?);
    }
    let mut tamper_sibling = human.enroll_sibling("sib-acc-6", "human-dev-6").await?;
    let mut fresh_sibling = human.enroll_sibling("sib-acc-7", "human-dev-7").await?;
    let full_human = human.manifest.clone();
    assert_eq!(full_human.devices.len(), 8, "8 active Born-PQ devices");
    assert_eq!(
        full_human.custody.as_ref().ok_or("human custody")?.publication.record.body.devices.len(),
        10,
        "8 active + 2 revoked historical devices in signed roster"
    );
    for peer in [&mut desktop, &mut fresh_sibling, &mut tamper_sibling] {
        peer.manifest = full_human.clone();
        peer.client.persist_observed_identity_directory_now(&full_human)?;
    }
    let now = crate::custody::network_now()?
        .max(full_human.custody.as_ref().ok_or("custody")?.publication.record.body.issued_at);
    crate::custody::tests::mark_live(&human.root.0, "human-acc", now)?;
    let created = create_test_agent(
        &AgentRequest {
            root: &human.root.0,
            human_account_id: "human-acc",
            human_principal: "human",
            human_vault: human.vault.as_ref(),
            arm_approval: &|plan_hash| human.vault.arm_agent_decision(plan_hash),
            agent_vault: human.vault.as_ref(),
            agent_principal: "qa-bot",
            display_name: "QA Bot R4",
            request_id: "bug-41-agent",
        },
        now,
    )?;
    let mut agent_client = RamfluxClient::new();
    agent_client.open_account_index(&human.root.0)?;
    agent_client.unlock_account(&created.account_id, created.passphrase.as_bytes())?;
    agent_client.initialize_born_v3_branch(&created.device_id, human.vault.clone()).await?;
    let agent_home_path = human.root.0.to_path_buf();
    let agent = NativeFixture::ready_in(
        agent_client,
        Home { root: crate::custody::tests::Root::new()?, account_root: &agent_home_path },
        human.vault.clone(),
        &created.account_id,
        &created.device_id,
        created.record,
    )?;
    assert_eq!(
        agent.manifest.custody.as_ref().and_then(|c| c.custodian_publication.as_ref()).map(|p| p
            .record
            .body
            .devices
            .len()),
        Some(10),
        "hosted HeadlessAi manifest carries custodian publication with 8 active + 2 revoked devices"
    );
    desktop.client.persist_observed_identity_directory_now(&agent.manifest)?;
    agent.client.persist_observed_identity_directory_now(&full_human)?;
    for local in [&desktop.client, &agent.client] {
        local.account_db()?.persist_client_record(
            "conversation",
            "thread",
            &json!({"kind":"direct","participants":["human","qa-bot"]}),
        )?;
    }
    Ok((desktop, fresh_sibling, tamper_sibling, agent))
}

fn assert_born_pq_accept_and_decline_budget(
    desktop: &crate::client::native_test_support::Fixture,
    agent: &crate::client::native_test_support::Fixture,
) -> TestResult {
    use prost::Message as _;
    use ramflux_protocol::{TaskDecline, message as g};
    let legacy_device_bytes: usize = [&desktop.manifest, &agent.manifest]
        .into_iter()
        .map(|m| {
            let mut dup = g::NativeDeviceManifest::try_from(m).expect("test: manifest");
            dup.devices = m
                .devices
                .iter()
                .map(|d| g::ManifestDevice {
                    principal_id: d.principal_id.clone(),
                    principal_commitment: d.principal_commitment.clone(),
                    device_id: d.device_id.clone(),
                    device_epoch: d.device_epoch,
                    branch_public_key: d.branch_public_key.clone(),
                    target_delivery_id: d.target_delivery_id.clone(),
                    branch_proof: None,
                    prekey_bundle: Some(g::NativePrekeyBundle {
                        canonical: ramflux_protocol::canonical_json_bytes(&d.prekey_bundle)
                            .expect("test: canonical bundle"),
                    }),
                    branch_authorized_event_id: d.branch_authorized_event_id.clone(),
                })
                .collect();
            dup.encoded_len()
        })
        .sum();
    assert!(
        legacy_device_bytes > super::super::MAX_DELIVERY_BYTES,
        "fixture must reproduce >448 KiB legacy multi-signer bloat (got {legacy_device_bytes})"
    );

    for (task_id, accept) in [("prx-accept", true), ("prx-decline", false)] {
        let prop = sign(
            &agent.client,
            "thread",
            &format!("prop-{task_id}"),
            TaskEventBody::Proposal(TaskProposal {
                task_id: task_id.into(),
                conversation_id: "thread".into(),
                proposer: "qa-bot".into(),
                assignee: "qa-bot".into(),
                title: "Approve shell".into(),
                steps: vec![TaskStep {
                    id: "shell".into(),
                    title: "Run date -u".into(),
                    state: TaskStatus::Proposed,
                    needs_me: None,
                }],
            }),
        )?;
        assert!(project(&desktop.client, &prop)?.accepted);
        let decision = if accept {
            TaskEventBody::Accept(TaskAccept { task_id: task_id.into(), version: 2 })
        } else {
            TaskEventBody::Decline(TaskDecline { task_id: task_id.into(), version: 2 })
        };
        let decided = sign(&desktop.client, "thread", &format!("dec-{task_id}"), decision)?;
        assert!(project(&desktop.client, &decided)?.accepted);
        let pages = desktop.client.task_own_packets(&decided)?;
        assert_eq!(pages.len(), 1);
        assert!(
            pages[0].len() <= super::super::MAX_DELIVERY_BYTES,
            "TaskOwnPacket ({}) must fit <= {}",
            pages[0].len(),
            super::super::MAX_DELIVERY_BYTES
        );
        crate::bus::dispatch::task_transport::check_preparation_budget(
            Some(&pages),
            7,
            1,
            decided.bytes()?.len(),
        )?;
        let parsed_page =
            own_history::TaskOwnPacket::decode(&pages[0])?.ok_or("decoded TaskOwnPacket")?;
        let generated = parsed_page.to_generated()?;
        assert_eq!(
            generated.manifests.len(),
            1,
            "only foreign peer manifest is bundled; own 8-device manifest is omitted"
        );
        assert_eq!(generated.manifests[0].principal_id, "qa-bot");
        assert!(
            generated.manifests[0].devices.is_empty(),
            "native custody manifest omits duplicate ManifestDevice prekey entries"
        );
    }
    Ok(())
}

fn assert_multipage_and_out_of_order_continuation(
    desktop: &crate::client::native_test_support::Fixture,
    fresh_sibling: &crate::client::native_test_support::Fixture,
    agent: &crate::client::native_test_support::Fixture,
) -> crate::client::native_test_support::TestResult<Vec<own_history::TaskOwnPacket>> {
    for version in 3..=17 {
        let upd = sign(
            &agent.client,
            "thread",
            &format!("upd-{version}"),
            TaskEventBody::Update(TaskUpdate {
                result_summary: None,
                task_id: "prx-accept".into(),
                version,
                state: TaskStatus::Running,
                steps: (0..64)
                    .map(|i| TaskStep {
                        id: if i == 0 { "shell".into() } else { format!("s-{i}") },
                        title: "x".repeat(128),
                        state: TaskStatus::Running,
                        needs_me: None,
                    })
                    .collect(),
                result_ref: None,
            }),
        )?;
        assert!(project(&desktop.client, &upd)?.accepted);
    }
    let last = desktop
        .client
        .task_history("thread", "prx-accept")?
        .events
        .last()
        .ok_or("last event")?
        .carrier
        .clone();
    let multi_pages = desktop.client.task_own_packets(&last)?;
    assert!(multi_pages.len() > 1, "large history splits into multiple pages");
    let page0 = own_history::TaskOwnPacket::decode(&multi_pages[0])?.ok_or("decoded page 0")?;
    let second_page =
        own_history::TaskOwnPacket::decode(&multi_pages[1])?.ok_or("decoded continuation page")?;
    assert!(
        second_page.to_generated()?.manifests.is_empty(),
        "continuation pages must not re-embed peer manifests"
    );

    fresh_sibling.client.account_db()?.persist_client_record(
        "conversation",
        "thread",
        &json!({"kind":"direct","participants":["human","qa-bot"]}),
    )?;
    let pre_err = fresh_sibling.client.import_task_own_packet(&second_page).unwrap_err();
    assert!(
        matches!(pre_err, SdkError::InboundPending(_)),
        "out-of-order continuation before Page 0 must be InboundPending, got {pre_err:?}"
    );

    let base_count = usize::try_from(second_page.to_generated()?.base)?;
    let full_hist = desktop.client.task_history("thread", "prx-accept")?;
    let prefix_hist = TaskHistory {
        events: full_hist.events[..base_count].to_vec(),
        created_at: full_hist.created_at,
        updated_at: full_hist.updated_at,
        checkpoint: None,
    };
    fresh_sibling
        .client
        .account_db()?
        .persist_actor_state(&scoped("history", "thread", "prx-accept")?, &prefix_hist)?;
    let missing_manifest_err =
        fresh_sibling.client.import_task_own_packet(&second_page).unwrap_err();
    assert!(
        matches!(missing_manifest_err, SdkError::InboundPending(_)),
        "continuation page with committed prefix but missing peer device manifest must return InboundPending, got {missing_manifest_err:?}"
    );
    fresh_sibling.client.import_task_own_packet(&page0)?;
    fresh_sibling.client.import_task_own_packet(&second_page)?;

    let exported = desktop.client.own_task_packets("human-dev-7")?;
    fresh_sibling.client.import_own_task_packets(&exported)?;
    let accepted_view = fresh_sibling.client.task_get(Some("thread"), "prx-accept")?;
    assert_eq!(accepted_view["version"], 17);
    assert_eq!(accepted_view["actor_kind_verified"], true);
    let declined_view = fresh_sibling.client.task_get(Some("thread"), "prx-decline")?;
    assert_eq!(declined_view["version"], 2);
    assert_eq!(declined_view["state"], "cancelled");
    assert_eq!(declined_view["actor_kind_verified"], true);
    Ok(exported)
}

fn assert_born_pq_rolling_ack_and_negative_controls(
    desktop: &crate::client::native_test_support::Fixture,
    tamper_sibling: &crate::client::native_test_support::Fixture,
    exported: &[own_history::TaskOwnPacket],
) -> TestResult {
    use prost::Message as _;
    use ramflux_protocol::message as g;
    let non_compact_human = g::NativeDeviceManifest::try_from(&desktop.manifest)?;
    assert_eq!(
        non_compact_human.devices.len(),
        8,
        "TaskAck / TryFrom preserves ManifestDevice entries for rolling signature parity"
    );
    assert!(
        non_compact_human.encoded_len() + 4096 <= super::super::MAX_DELIVERY_BYTES,
        "8-device Born-PQ TaskAck manifest ({}) fits within 448 KiB budget",
        non_compact_human.encoded_len()
    );

    assert!(
        own_history::TaskOwnPacket::decode(&vec![0u8; super::super::MAX_DELIVERY_BYTES + 1])
            .is_err()
    );
    let runaway_pages = vec![vec![0u8; super::super::MAX_DELIVERY_BYTES]; 10];
    assert!(
        crate::bus::dispatch::task_transport::check_preparation_budget(
            Some(&runaway_pages),
            7,
            1,
            1024,
        )
        .is_err()
    );
    let mut tampered_wire = exported[0].to_generated()?;
    tampered_wire.history.as_mut().ok_or("history")?.events[0]
        .carrier
        .as_mut()
        .ok_or("carrier")?
        .signature
        .replace_range(0..4, "AAAA");
    let tampered_packet = own_history::TaskOwnPacket::from_generated(&tampered_wire)?;
    tamper_sibling.client.import_own_task_packets(&[tampered_packet])?;
    assert!(
        tamper_sibling.client.task_get(Some("thread"), "prx-accept")?.is_null()
            && tamper_sibling.client.task_get(Some("thread"), "prx-decline")?.is_null(),
        "tampered Born-PQ signature must be rejected without projecting state"
    );
    assert_ne!(tamper_sibling.client.account_db()?.task_state_usage("task/import_skip/")?.0, 0);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn eight_device_born_pq_custodian_and_hosted_agent_accept_decline_fit_own_packet_budget()
-> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        let (desktop, fresh_sibling, tamper_sibling, agent) =
            Box::pin(eight_device_born_pq_human_and_hosted_agent()).await?;
        assert_born_pq_accept_and_decline_budget(&desktop, &agent)?;
        let exported =
            assert_multipage_and_out_of_order_continuation(&desktop, &fresh_sibling, &agent)?;
        assert_born_pq_rolling_ack_and_negative_controls(&desktop, &tamper_sibling, &exported)?;
        Ok(())
    })
    .await?
}
