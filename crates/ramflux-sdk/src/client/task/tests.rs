// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Authenticated task runtime fixtures and behavioral authority/projection tests.
use super::*;
use crate::{RamfluxClient, SdkError};
use ramflux_protocol::{
    TaskAccept, TaskEvent, TaskEventBody, TaskProposal, TaskStart, TaskStatus, TaskStep, TaskUpdate,
};
use serde_json::json;

type TestResult = Result<(), Box<dyn std::error::Error>>;
struct Fixture {
    human: TaskClient,
    agent: TaskClient,
    root: ramflux_test_support::TestPath,
}
struct TaskClient(Box<crate::bus::state::LocalBusAccountState>);
impl std::ops::Deref for TaskClient {
    type Target = RamfluxClient;
    fn deref(&self) -> &Self::Target {
        &self.0.client
    }
}
impl std::ops::DerefMut for TaskClient {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0.client
    }
}
fn client(
    root: ramflux_test_support::TestPath,
    id: &str,
    _seed: u8,
) -> Result<TaskClient, SdkError> {
    let native = crate::client::native_test_support::Fixture::blocking_with_principal_at(
        root,
        id,
        &format!("{id}-device"),
        id,
    )
    .map_err(|error| SdkError::LocalBus(format!("task native fixture: {error}")))?;
    Ok(TaskClient(Box::new(native.into_bus())))
}
async fn sibling(
    owner: &mut TaskClient,
    id: &str,
    device: &str,
) -> Result<TaskClient, Box<dyn std::error::Error>> {
    Ok(TaskClient(Box::new(
        crate::client::native_test_support::bus::sibling(&mut owner.0, id, device).await?,
    )))
}
impl Fixture {
    fn assert_unsigned_native_profile_refused(&self) -> TestResult {
        for (local, remote) in [(&self.human, &self.agent), (&self.agent, &self.human)] {
            let mut unsigned = own::manifest(remote)?;
            let principal = unsigned.principal_id.clone();
            let before = local.read_profile_facts(&principal).ok_or("verified native profile")?;
            let record = &mut unsigned.custody.as_mut().ok_or("native custody")?.publication.record;
            let mut missing = serde_json::to_value(&record)?;
            missing["body"].as_object_mut().ok_or("native record body")?.remove("profile");
            assert!(
                serde_json::from_value::<
                    ramflux_protocol::custody::Envelope<ramflux_protocol::custody::DeviceSet>,
                >(missing)
                .is_err(),
                "current native records must carry their signed profile fact"
            );
            record.signature.clear();
            assert!(
                local.persist_observed_identity_directory_now(&unsigned).is_err(),
                "an unsigned native profile must not become verified task authority"
            );
            assert_eq!(
                local.read_profile_facts(&principal).ok_or("retained native profile")?.profile,
                before.profile,
                "refused unsigned evidence must not replace the verified native profile"
            );
        }
        Ok(())
    }
    fn new() -> Result<Self, SdkError> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!(
                "rf-task-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
        let human = client(root.child("human"), "human", 61)?;
        let agent = client(root.child("agent"), "agent", 71)?;
        for (local, remote) in [(&human, &agent), (&agent, &human)] {
            local.persist_observed_identity_directory_now(&own::manifest(remote)?)?;
            local.account_db()?.persist_client_record(
                "conversation",
                "thread",
                &json!({"kind":"direct","participants":["human","agent"]}),
            )?;
        }
        Ok(Self { human, agent, root })
    }
}
fn sign(
    client: &RamfluxClient,
    conversation: &str,
    id: &str,
    body: TaskEventBody,
) -> Result<carrier::Carrier, SdkError> {
    let d = client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
    let e = TaskEvent::new(
        conversation.into(),
        body,
        crate::prelude::sdk_device_signed_fields(&d.device_id, ""),
    )
    .map_err(|error| crate::task_refusal::protocol(&error))?;
    client.sign_task_event(e, id.into(), None)
}
fn project(
    client: &RamfluxClient,
    carrier: &carrier::Carrier,
) -> Result<projection::Outcome, SdkError> {
    client
        .project_task_message(
            &Delivery {
                conversation: &carrier.conversation_id,
                message: &carrier.message_id,
                principal: &carrier.principal_id,
                device: &carrier.device_id,
                at: crate::time::now_unix_timestamp(),
            },
            &carrier.bytes()?,
        )?
        .ok_or_else(|| invalid("task projection missing"))
}
fn start(id: &str, conversation: &str) -> TaskEventBody {
    TaskEventBody::Start(TaskStart {
        task_id: id.into(),
        conversation_id: conversation.into(),
        requester: "human".into(),
        assignee: "agent".into(),
        text: "Find the answer".into(),
        constraints: Some("Use trusted sources".into()),
    })
}
fn proposal() -> TaskEventBody {
    TaskEventBody::Proposal(TaskProposal {
        task_id: "proposal".into(),
        conversation_id: "thread".into(),
        proposer: "agent".into(),
        assignee: "agent".into(),
        title: "Find the answer".into(),
        steps: vec![TaskStep {
            id: "step".into(),
            title: "Research".into(),
            state: TaskStatus::Proposed,
            needs_me: None,
        }],
    })
}
#[test]
fn task_carriers_preserve_typed_event_bytes_and_reject_duplicate_json_members() -> TestResult {
    let f = Fixture::new()?;
    let c = sign(&f.human, "thread", "start", start("task", "thread"))?;
    let original = ramflux_protocol::decode_base64url(&c.wire_base64)?;
    let decoded = carrier::Carrier::decode(&c.bytes()?)?.ok_or("carrier missing")?;
    assert_eq!(
        decoded.to_generated()?,
        c.to_generated()?,
        "typed event and signature survive conversion"
    );
    assert_eq!(decoded.bytes()?, c.bytes()?, "exact typed carrier survives conversion");
    decoded.verify(&f.agent.task_signer_key("human", "human-device")?)?;
    let mut duplicate = c;
    let raw = String::from_utf8(original)?.replacen('{', "{\"conversation_id\":\"other\",", 1);
    duplicate.wire_base64 = ramflux_protocol::encode_base64url(raw);
    assert!(duplicate.event().is_err());
    Ok(())
}
#[test]
fn task_actor_kind_is_unverified_and_agent_cannot_accept_its_own_proposal() -> TestResult {
    let f = Fixture::new()?;
    f.assert_unsigned_native_profile_refused()?;
    let proposal = sign(&f.agent, "thread", "proposal", proposal())?;
    assert!(project(&f.human, &proposal)?.accepted);
    let self_accept = sign(
        &f.agent,
        "thread",
        "bad-accept",
        TaskEventBody::Accept(TaskAccept { task_id: "proposal".into(), version: 2 }),
    )?;
    assert!(!project(&f.human, &self_accept)?.accepted);
    assert_eq!(f.human.task_get(Some("thread"), "proposal")?["version"], 1);
    let accepted = sign(
        &f.human,
        "thread",
        "accept",
        TaskEventBody::Accept(TaskAccept { task_id: "proposal".into(), version: 2 }),
    )?;
    assert!(project(&f.human, &accepted)?.accepted);
    let row = f.human.task_get(Some("thread"), "proposal")?;
    assert_eq!(row["requester"], "human");
    assert_eq!(row["actors"]["acceptor"]["principal_id"], "human");
    assert_eq!(row["actors"]["requester"]["actor_kind_verified"], true);
    assert_eq!(row["actors"]["assignee"]["actor_kind_verified"], true);
    assert_eq!(row["actors"]["acceptor"]["actor_kind_verified"], true);
    assert_eq!(row["actor_kind_verified"], true);
    Ok(())
}
#[test]
fn task_ids_in_different_conversations_do_not_share_state() -> TestResult {
    let f = Fixture::new()?;
    f.agent.account_db()?.persist_client_record(
        "conversation",
        "other",
        &json!({"kind":"direct","participants":["human","agent"]}),
    )?;
    for conversation in ["thread", "other"] {
        assert!(
            project(
                &f.agent,
                &sign(&f.human, conversation, conversation, start("same-id", conversation))?
            )?
            .accepted
        );
    }
    assert_eq!(f.agent.task_get(Some("thread"), "same-id")?["version"], 1);
    assert_eq!(f.agent.task_get(Some("other"), "same-id")?["version"], 1);
    assert!(f.agent.task_get(None, "same-id").is_err());
    Ok(())
}
#[test]
fn a_nonmember_cannot_start_or_be_assigned_a_conversation_task() -> TestResult {
    let f = Fixture::new()?;
    let mut event = start("outside", "thread");
    if let TaskEventBody::Start(v) = &mut event {
        v.assignee = "outsider".into();
    }
    assert!(!project(&f.agent, &sign(&f.human, "thread", "bad", event)?)?.accepted);
    assert_eq!(f.agent.task_get(Some("thread"), "outside")?, serde_json::Value::Null);
    Ok(())
}
#[test]
fn rejected_updates_leave_task_revision_and_steps_unchanged_and_replays_are_idempotent()
-> TestResult {
    let f = Fixture::new()?;
    let c = sign(&f.human, "thread", "start", start("task", "thread"))?;
    assert!(project(&f.agent, &c)?.accepted);
    assert!(project(&f.agent, &c)?.accepted);
    let before = f.agent.task_get(Some("thread"), "task")?;
    let wrong = sign(
        &f.human,
        "thread",
        "bad-update",
        TaskEventBody::Update(TaskUpdate {
            result_summary: None,
            task_id: "task".into(),
            version: 2,
            state: TaskStatus::Done,
            steps: Vec::new(),
            result_ref: None,
        }),
    )?;
    assert!(!project(&f.agent, &wrong)?.accepted);
    assert_eq!(f.agent.task_get(Some("thread"), "task")?, before);
    assert_eq!(f.agent.task_history("thread", "task")?.events.len(), 1);
    Ok(())
}
#[test]
fn task_journal_contains_metadata_and_survives_a_reader_restart() -> TestResult {
    let f = Fixture::new()?;
    let c = sign(&f.human, "thread", "start", start("task", "thread"))?;
    assert!(project(&f.agent, &c)?.accepted);
    let journal = f.agent.account_db()?.journal_after(0, 128)?;
    let text = serde_json::to_string(&journal)?;
    assert!(!text.contains("Find the answer"));
    assert!(!text.contains("Use trusted sources"));
    assert!(text.contains("task.changed"));
    let mut reader = RamfluxClient::new();
    reader.active_account_db = Some(f.agent.account_db()?.open_reader()?);
    assert_eq!(reader.task_get(Some("thread"), "task")?["version"], 1);
    Ok(())
}

#[path = "decision_tests.rs"]
mod decisions;

#[test]
fn out_of_order_task_revisions_wait_durably_and_apply_after_the_missing_start() -> TestResult {
    let f = Fixture::new()?;
    let update = sign(
        &f.agent,
        "thread",
        "early-update",
        TaskEventBody::Update(TaskUpdate {
            result_summary: None,
            task_id: "task".into(),
            version: 2,
            state: TaskStatus::Running,
            steps: Vec::new(),
            result_ref: None,
        }),
    )?;
    assert!(project(&f.human, &update)?.pending);
    assert_eq!(f.human.task_get(Some("thread"), "task")?, serde_json::Value::Null);
    assert_eq!(f.human.account_db()?.task_state_usage("task/pending/")?.0, 1);
    assert_eq!(f.human.retry_pending_tasks(crate::time::now_unix_timestamp())?, 0);
    let start = sign(&f.human, "thread", "start", start("task", "thread"))?;
    assert!(project(&f.human, &start)?.accepted);
    assert_eq!(f.human.task_get(Some("thread"), "task")?["version"], 2);
    assert_eq!(f.human.account_db()?.task_state_usage("task/pending/")?.0, 0);
    assert_eq!(f.human.retry_pending_tasks(crate::time::now_unix_timestamp())?, 0);
    Ok(())
}
#[test]
fn task_holdback_is_bounded_and_one_expired_task_does_not_block_another_conversation() -> TestResult
{
    let f = Fixture::new()?;
    for index in 0..8 {
        let c = sign(
            &f.agent,
            "thread",
            &format!("early-{index}"),
            TaskEventBody::Update(TaskUpdate {
                result_summary: None,
                task_id: format!("missing-{index}"),
                version: 2,
                state: TaskStatus::Running,
                steps: Vec::new(),
                result_ref: None,
            }),
        )?;
        assert!(project(&f.human, &c)?.pending);
    }
    let overflow = sign(
        &f.agent,
        "thread",
        "overflow",
        TaskEventBody::Update(TaskUpdate {
            result_summary: None,
            task_id: "overflow".into(),
            version: 2,
            state: TaskStatus::Running,
            steps: Vec::new(),
            result_ref: None,
        }),
    )?;
    assert!(project(&f.human, &overflow).is_err());
    assert_eq!(f.human.account_db()?.task_state_usage("task/pending/")?.0, 8);
    f.human.account_db()?.persist_client_record(
        "conversation",
        "other",
        &json!({"kind":"direct","participants":["human","agent"]}),
    )?;
    let c = sign(&f.human, "other", "valid-start", start("valid", "other"))?;
    assert!(project(&f.human, &c)?.accepted);
    f.human.retry_pending_tasks(crate::time::now_unix_timestamp() + 601)?;
    assert_eq!(f.human.account_db()?.task_state_usage("task/pending/")?.0, 0);
    assert_eq!(f.human.task_get(Some("other"), "valid")?["version"], 1);
    Ok(())
}
#[test]
fn an_envelope_clock_or_random_task_ids_cannot_bypass_principal_admission_limits() -> TestResult {
    let _rate = super::quota::small_task_rate_budget(512, 128, 64);
    let f = Fixture::new()?;
    for index in 0..128 {
        // Invalid assignee still consumes the principal budget, without creating task histories.
        let mut body = start(&format!("invalid-{index}"), "thread");
        if let TaskEventBody::Start(s) = &mut body {
            s.assignee = "outsider".into();
        }
        let c = sign(&f.human, "thread", &format!("invalid-{index}"), body)?;
        let result = f.agent.project_task_message(
            &Delivery {
                conversation: "thread",
                message: &c.message_id,
                principal: "human",
                device: "human-device",
                at: i64::MAX - i64::from(index),
            },
            &c.bytes()?,
        )?;
        assert!(!result.ok_or("task missing")?.accepted);
    }
    assert_eq!(f.agent.account_db()?.task_state_usage("task/history/")?.0, 0);
    assert!(
        project(
            &f.agent,
            &sign(&f.human, "thread", "over-budget", start("over-budget", "thread"))?
        )
        .is_err()
    );
    assert!(f.agent.account_db()?.task_state_usage("task/rejected/")?.0 <= 256);
    Ok(())
}

#[path = "surface_tests.rs"]
mod surfaces;

#[path = "own_tests.rs"]
pub(crate) mod own;

#[path = "control_tests.rs"]
mod controls;

#[path = "holdback_tests.rs"]
mod holdback_regressions;
#[path = "lifecycle_tests.rs"]
mod lifecycle_regressions;

#[path = "quota_tests.rs"]
mod signer_quota_regressions;

#[path = "approval_tests.rs"]
mod approval_regressions;
