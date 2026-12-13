// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Conditional PUT admission preserves offline work and refuses relay work before receipts.

use super::spool_tests::{
    ACCOUNT, OBJECT_ID, OPERATION, begin_body, chunk_body, finish_body, make_state, plaintext_hash,
    temp_data_root,
};
use crate::bus::{actor::AccountCommand, mutation_intent::MutationIntent};
use crate::prelude::*;
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_OPERATION: AtomicU64 = AtomicU64::new(0);

fn command(method: &str, body: serde_json::Value) -> AccountCommand {
    let (outbound, _) = mpsc::channel(1);
    let mut request = LocalBusFrame::request(method, Some(ACCOUNT.into()), "object", method, body);
    // LIVE is process-wide even though each fixture owns a separate database.
    let operation = NEXT_OPERATION.fetch_add(1, Ordering::Relaxed);
    request.operation_id = Some(format!("conditional-{method}-{operation}"));
    AccountCommand {
        admission: None,
        private: None,
        request,
        connection_id: 1,
        topics: BTreeSet::new(),
        attended: false,
        nodes: None,
        outbound: outbound.into(),
        reply: None,
    }
}
async fn request(
    state: &mut LocalBusDaemonState,
    streaming: bool,
    relay: bool,
) -> Result<AccountCommand, SdkError> {
    let bytes = b"conditional put";
    let endpoint = relay.then(|| "http://127.0.0.1:9".to_owned());
    if !streaming {
        return Ok(command(
            "object.put",
            json!({"object_id":OBJECT_ID,"operation_id":OPERATION,
            "plaintext_base64":ramflux_protocol::encode_base64url(bytes), "chunk_size":1024,
            "relay_endpoint":endpoint}),
        ));
    }
    let mut begin = begin_body(bytes.len(), &plaintext_hash(bytes));
    begin["relay_endpoint"] = json!(endpoint);
    for (method, body) in [("object.put.begin", begin), ("object.put.chunk", chunk_body(0, bytes))]
    {
        let frame = LocalBusFrame::request(method, Some(ACCOUNT.into()), "object", method, body);
        super::dispatch_object_bus_request(&frame, state).await?;
    }
    Ok(command("object.put.finish", finish_body()))
}

#[tokio::test]
async fn conditional_puts_keep_local_work_offline_and_refuse_relay_before_any_receipt()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::time::timeout(Duration::from_secs(30), Box::pin(offline_cases())).await?
}
async fn offline_cases() -> Result<(), Box<dyn std::error::Error>> {
    for streaming in [false, true] {
        for relay in [false, true] {
            let root = temp_data_root("conditional-gate");
            let mut state = make_state(&root);
            state
                .accounts
                .get_mut(ACCOUNT)
                .ok_or(SdkError::AccountDbNotUnlocked)?
                .timeouts
                .network_wait = Duration::ZERO;
            if relay {
                let account =
                    state.accounts.get_mut(ACCOUNT).ok_or(SdkError::AccountDbNotUnlocked)?;
                crate::bus::runtime_tests::graft_explicit_native_root(
                    &mut account.client,
                    ACCOUNT,
                )?;
            }
            let command = request(&mut state, streaming, relay).await?;
            let intent = MutationIntent::new(&command.request)?;
            let result =
                Box::pin(crate::bus::mutations::execute(&mut state, ACCOUNT, &command)).await;
            let account = state.accounts.get(ACCOUNT).ok_or(SdkError::AccountDbNotUnlocked)?;
            if relay {
                assert!(
                    matches!(
                        result,
                        Err(SdkError::NetworkingPending | SdkError::NetworkingPendingContext { .. })
                    ),
                    "{} must refuse offline relay work",
                    command.request.method
                );
                assert!(
                    intent.lookup(account.client.account_db()?)?.is_none(),
                    "no generic Pending receipt before Live"
                );
                assert!(
                    account.client.object_operation(OBJECT_ID)?.is_none(),
                    "no object Pending or LocalCommitted row before Live"
                );
                if streaming {
                    let spool = account
                        .object_put_spools
                        .get(OPERATION)
                        .ok_or("finish removed its spool before the network gate")?;
                    assert!(spool.path.exists());
                }
            } else {
                assert_eq!(result?.body["committed"], true);
                assert!(intent.lookup(account.client.account_db()?)?.is_some());
                assert_eq!(
                    account
                        .client
                        .object_operation(OBJECT_ID)?
                        .ok_or("missing committed operation")?
                        .state,
                    OBJECT_OPERATION_COMMITTED
                );
            }
            if let Some(connection) = account.connection.as_ref() {
                connection.stop().await;
            }
            drop(state);
            std::fs::remove_dir_all(root)?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn conditional_object_delete_keeps_local_tombstones_offline_and_gates_relay_before_reserve()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::time::timeout(Duration::from_secs(30), Box::pin(offline_delete_cases())).await?
}
async fn offline_delete_cases() -> Result<(), Box<dyn std::error::Error>> {
    for relay in [false, true] {
        let root = temp_data_root("conditional-delete");
        let mut state = make_state(&root);
        state
            .accounts
            .get_mut(ACCOUNT)
            .ok_or(SdkError::AccountDbNotUnlocked)?
            .timeouts
            .network_wait = Duration::ZERO;
        let put = request(&mut state, false, false).await?;
        Box::pin(crate::bus::mutations::execute(&mut state, ACCOUNT, &put)).await?;
        if relay {
            let account = state.accounts.get_mut(ACCOUNT).ok_or(SdkError::AccountDbNotUnlocked)?;
            crate::bus::runtime_tests::graft_explicit_native_root(&mut account.client, ACCOUNT)?;
        }
        let delete = command(
            "object.delete",
            json!({"object_id":OBJECT_ID,
            "relay_endpoint":relay.then(||"http://127.0.0.1:9".to_owned())}),
        );
        let intent = MutationIntent::new(&delete.request)?;
        let result = Box::pin(crate::bus::mutations::execute(&mut state, ACCOUNT, &delete)).await;
        let account = state.accounts.get(ACCOUNT).ok_or(SdkError::AccountDbNotUnlocked)?;
        if relay {
            assert!(
                matches!(
                    result,
                    Err(SdkError::NetworkingPending | SdkError::NetworkingPendingContext { .. })
                ),
                "a relay tombstone requires Live before any reserve"
            );
            assert!(
                intent.lookup(account.client.account_db()?)?.is_none(),
                "relay refusal must leave no Pending receipt"
            );
            assert!(!account.client.account_db()?.object_is_tombstoned(OBJECT_ID)?);
        } else {
            assert_eq!(result?.body["tombstoned"], true);
            assert!(account.client.account_db()?.object_is_tombstoned(OBJECT_ID)?);
            assert!(intent.lookup(account.client.account_db()?)?.is_some());
        }
        if let Some(connection) = account.connection.as_ref() {
            connection.stop().await;
        }
        drop(state);
        std::fs::remove_dir_all(root)?;
    }
    Ok(())
}
