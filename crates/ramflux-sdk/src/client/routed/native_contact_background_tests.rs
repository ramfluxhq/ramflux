// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The background bootstrap phases charge once and commit through the shared native verifier.

use super::*;
use crate::bus::{
    connection_manager::{AccountWork, ReceiveEntry},
    contact_backpressure::Backpressure,
    couriers::writer::Writer,
    sync_driver::source::{PreparedSource, prepare},
};
use crate::client::identity_authority::HeadUse;

#[tokio::test]
async fn native_contact_background_bootstrap_and_contact_backpressure_record() -> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        let mut sender = NativeFixture::new("alice").await?;
        let mut target = NativeFixture::new("bob").await?;
        let directory = Directory::from_records(
            &sender.root.0,
            vec![sender.manifest.clone(), target.manifest.clone()],
        )
        .await?;
        let mut state = native_state(&mut sender, &mut target, &directory)?;
        call(
            &mut state,
            "alice",
            "contact.add",
            json!({"principal_id":target.manifest.principal_id}),
        )
        .await?;
        let envelope = directory.captured.lock().map_err(|_| "capture")?.pop().ok_or("request")?;
        let entry = GatewayInboxEntry {
            forwarded: false,
            inbox_seq: 1,
            target_delivery_id: envelope.target_delivery_id.clone(),
            envelope,
        };
        let receiver = state.accounts.get_mut("bob").ok_or("receiver")?;
        let bucket = format!("bootstrap:{}", sender.manifest.principal_commitment);
        for _ in 0..31 {
            assert!(receiver.client.account_db()?.charge_contact_request(
                &bucket,
                32,
                3600,
                now_unix_timestamp(),
            )?);
        }
        let before = directory.manifest_fetches.load(Ordering::SeqCst);
        let prepared = prepare_bootstrap(receiver, entry.clone()).await?.ok_or("prelude")?;
        let prepared = (*prepared)?;
        assert!(prepared.candidate.is_some());
        assert_eq!(directory.manifest_fetches.load(Ordering::SeqCst), before + 2);
        let db = receiver.client.account_db()?;
        assert!(!db.contact_request_budget_available(&bucket, 32, now_unix_timestamp())?);
        assert_eq!(db.actor_state_keys("dm-pair/session/")?, Vec::<String>::new());
        assert!(db.contact_request(&sender.manifest.principal_commitment, "inbound")?.is_none());
        let mut engine = receiver.session_client().await?;
        let outcome = receiver
            .client
            .apply_routed_prepared_entry(
                &mut engine,
                &super::super::super::review::pool()?,
                &entry,
                Ok(prepared),
            )
            .await?;
        assert!(outcome.plaintext.is_none());
        assert_eq!(directory.manifest_fetches.load(Ordering::SeqCst), before + 2);
        let db = receiver.client.account_db()?;
        assert_eq!(
            db.contact_request(&sender.manifest.principal_commitment, "inbound",)?
                .ok_or("request")?
                .state,
            "pending"
        );
        assert!(db.actor_state_exists(
            &receiver.client.authenticated_committed_key(HeadUse::NewAuthorization, &entry)?
        )?);
        assert!(
            db.actor_state_keys("dm-pair/session/")?.is_empty(),
            "MLS bootstrap must not create pair sessions"
        );
        let sender_anchor = &sender.manifest.principal_commitment;
        assert!(
            receiver
                .client
                .current_custody_authority(sender_anchor, crate::custody::network_now()?)?
                .is_some(),
            "bootstrap must retain the authenticated sender custody authority"
        );
        let own = receiver.client.own_account_anchor()?;
        let scope = crate::mls::order::Scope::dm(&own, sender_anchor)?;
        let runtime = crate::mls::MlsRuntime::open_for(&receiver.client, &[sender_anchor])?;
        let conversation = crate::mls::order::ConvStore::new(runtime.mls().kv())
            .get(&scope.conversation_id)?
            .ok_or("test: MLS DM conversation missing after bootstrap")?;
        assert!(
            runtime.mls().status(&conversation.group_id)?.members.iter().any(|member| {
                member.root_commitment.as_deref() == Some(sender_anchor.as_str())
                    && member.device_id.as_deref() == Some(sender.config.device_id.as_str())
            }),
            "bootstrap group must contain the sender device"
        );
        let admission_key = receiver.client.inbox_admission_key(&entry)?;
        db.defer_inbox_entry(&admission_key, &serde_json::to_vec(&entry)?, now_unix_timestamp())?;
        let mut backpressure = Backpressure::default();
        assert!(backpressure.record(&receiver.client, &entry, now_unix_timestamp())?);
        assert!(!db.has_inbox_retry(&admission_key)?);
        assert!(db.actor_state_exists("contact-admission/backpressure")?);
        receiver.install_test_session(engine);
        Ok(())
    })
    .await?
}

async fn prepare_bootstrap(
    receiver: &mut LocalBusAccountState,
    entry: GatewayInboxEntry,
) -> Result<PreparedSource, SdkError> {
    let backpressure = Box::new(Backpressure::load(&receiver.client, now_unix_timestamp())?);
    let (sender, mut work) = crate::bus::connection_manager::WorkSender::channel(2);
    let writer = Writer::new(sender, 1);
    let task = prepare(
        &writer,
        ReceiveEntry { entry, retry_key: None, replay: false, turn: None },
        backpressure,
    );
    tokio::pin!(task);
    loop {
        tokio::select! {
            result=&mut task => return result.map(|(_, _, source)| source),
            checkpoint=work.recv()=> match checkpoint {
                Some(AccountWork::Courier(checkpoint)) if checkpoint.generation == 1 => {
                    checkpoint.apply(receiver);
                }
                _ => return Err(SdkError::GatewaySessionNotEstablished),
            }
        }
    }
}
