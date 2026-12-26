// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Courier priority and task-only federation capacity regressions over real host exchanges.

use crate::bus::connection_manager::ConnectionHandle;
use crate::bus::connection_manager::tests::{config, entry, fixture, send, watchdog};
use crate::{GatewayClientFrame, GatewayServerFrame};
use std::time::Duration;
use tokio::time::Instant;

type Case = Result<(), Box<dyn std::error::Error>>;

fn cursor(
    handle: ConnectionHandle,
    deadline: Instant,
) -> tokio::task::JoinHandle<Result<Option<crate::GatewayCursor>, crate::SdkError>> {
    tokio::spawn(async move { handle.call(|engine| Box::pin(engine.cursor()), deadline).await })
}
async fn wait_for_queued(handle: &ConnectionHandle, count: usize) {
    while handle.queued_calls() != count {
        tokio::task::yield_now().await;
    }
}

/// The receipt's group material is the C1 first-contact network call: the node's `KeyPackage`
/// fetch. A client the receipt courier owns carries the priority class, so its fetch is served
/// before the already queued bulk calls once the host frees its single in-flight exchange.
#[tokio::test]
async fn receipt_key_package_fetch_not_starved_by_bulk() -> Case {
    watchdog(async {
        let (handle, mut io) = fixture().await?;
        let first = cursor(handle.clone(), Instant::now() + Duration::from_secs(600));
        assert!(matches!(io.output.recv().await, Some(GatewayClientFrame::Cursor { .. })));
        let mut bulk = Vec::new();
        for _ in 0..crate::bus::runtime_limits::CALL_QUEUE {
            bulk.push(cursor(handle.clone(), Instant::now() + Duration::from_secs(600)));
        }
        wait_for_queued(&handle, crate::bus::runtime_limits::CALL_QUEUE).await;
        let receipt = {
            let handle = handle.clone();
            tokio::spawn(async move {
                let metadata = handle.metadata().ok_or(crate::SdkError::NetworkingPending)?;
                let mut client = crate::bus::connection_manager::SessionClient::new(
                    handle,
                    metadata,
                    Instant::now() + Duration::from_secs(600),
                )
                .with_class(crate::bus::connection_manager::CallClass::Priority);
                crate::mls::key_packages::fetch(&mut client, "receipt-peer").await
            })
        };
        wait_for_queued(&handle, crate::bus::runtime_limits::CALL_QUEUE + 1).await;
        assert_eq!(handle.queued_calls(), crate::bus::runtime_limits::CALL_QUEUE + 1);
        send(&io, &GatewayServerFrame::Cursor { cursor: None })?;
        first.await??;
        assert!(
            matches!(io.output.recv().await, Some(GatewayClientFrame::KeyPackageFetch { anchor }) if anchor == "receipt-peer"),
            "the priority KeyPackage fetch must run before every queued bulk call"
        );
        send(
            &io,
            &GatewayServerFrame::KeyPackages {
                response: crate::mls::key_packages::KeyPackageFetchResponse::default(),
            },
        )?;
        assert!(
            matches!(
                receipt.await?,
                Ok(crate::mls::key_packages::FetchOutcome::Fetched(packages)) if packages.is_empty()
            ),
            "an empty node answer is a completed fetch"
        );
        assert!(bulk.iter().all(|call| !call.is_finished()), "bulk calls stayed queued");
        for call in bulk {
            call.abort();
            let _ = call.await;
        }
        handle.stop().await;
        Ok(())
    })
    .await
}

/// The class a courier names travels with the `EnsureDm` work to the account writer, which
/// runs the lifecycle's network calls in it (`apply_mls_prepare` and the test mirror).
#[tokio::test]
async fn ensure_dm_carries_the_courier_class_to_the_account_writer() -> Case {
    use crate::bus::connection_manager::{AccountWork, CallClass};
    watchdog(async {
        let (handle, _io) = fixture().await?;
        let (writer, mut checkpoints) = tokio::sync::mpsc::channel(2);
        let context = handle.test_context_with_work(writer);
        let config = config()?;
        for class in [CallClass::Priority, CallClass::Bulk] {
            let request = crate::client::routed::SendMaterialRequest {
                root: None,
                prekey: None,
                dm: Some(("peer-anchor".into(), "receipt".into())),
            };
            let fetch =
                crate::bus::couriers::pair_material::fetch(&context, &config, request, class);
            let consume = async {
                let Some(AccountWork::EnsureDm { anchor, class: carried, reply, .. }) =
                    checkpoints.recv().await
                else {
                    return Err("test: expected an EnsureDm checkpoint");
                };
                assert_eq!(anchor, Some(("peer-anchor".into(), "receipt".into())));
                assert!(carried == class, "the courier's class must reach the account writer");
                let _ = reply.send(Ok(()));
                Ok(())
            };
            let (fetched, consumed) = tokio::join!(fetch, consume);
            consumed?;
            fetched?;
        }
        handle.stop().await;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn group_and_call_control_bypass_saturated_task_limiter() -> Case {
    let limiter = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    super::federation::TEST_LIMITER
        .scope(
            limiter.clone(),
            watchdog(async move {
                let capacity = limiter;
                let _permits = capacity.acquire_many(4).await?;
                let (handle, mut io) = fixture().await?;
                let server = tokio::spawn(async move {
                    for _ in 0..2 {
                        let Some(GatewayClientFrame::Submit { submit }) = io.output.recv().await
                        else {
                            return Err("test: expected gateway Submit");
                        };
                        assert_eq!(
                            submit.target_node.as_deref(),
                            Some("b"),
                            "federated target lost"
                        );
                        let mut accepted = entry("bypass", 1).map_err(|_| "test: entry")?;
                        accepted.envelope = submit.envelope;
                        send(&io, &GatewayServerFrame::Deliver { entry: accepted })
                            .map_err(|_| "test: reply")?;
                    }
                    Ok::<_, &'static str>(())
                });
                let context = handle.test_context();
                let route = crate::LocalBusFederationRoute {
                    source_node_id: "a".into(),
                    target_node_id: "b".into(),
                    required_capability: "group".into(),
                };
                let envelope = entry("bypass", 1)?.envelope;
                assert!(matches!(
                    crate::bus::couriers::federation::submit_until(
                        &context,
                        envelope.clone(),
                        Some(route.clone()),
                        context.call_deadline(),
                        false
                    )
                    .await,
                    Err(crate::SdkError::TaskForwardWorkerCapacity)
                ));
                crate::bus::couriers::federation::submit(
                    &context,
                    envelope.clone(),
                    Some(route.clone()),
                )
                .await?;
                crate::bus::couriers::federation::submit_until(
                    &context,
                    envelope,
                    Some(route),
                    context.call_deadline(),
                    true,
                )
                .await?;
                server.await??;
                handle.stop().await;
                Ok(())
            }),
        )
        .await
}

#[tokio::test]
async fn task_courier_priority_submit_enforces_forward_limiter_and_timeout_error() -> Case {
    let limiter = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    super::federation::TEST_LIMITER
        .scope(
            limiter.clone(),
            watchdog(async move {
                let permits = limiter.acquire_many(4).await?;
                let (handle, mut io) = fixture().await?;
                let context = handle.test_context();
                let route = crate::LocalBusFederationRoute {
                    source_node_id: "a".into(),
                    target_node_id: "b".into(),
                    required_capability: "task".into(),
                };
                let envelope = entry("task-courier-priority", 1)?.envelope;

                // 1. Saturated federated task-forward limiter MUST still block task courier submits.
                assert!(matches!(
                    crate::bus::couriers::federation::submit_task_classified_until(
                        &context,
                        envelope.clone(),
                        Some(route.clone()),
                        context.call_deadline(),
                    )
                    .await,
                    Err(crate::SdkError::TaskForwardWorkerCapacity)
                ));

                // 2. Expired deadline MUST return TaskDeliveryTimeout (never ShutdownDraining) without sending.
                let expired = tokio::time::Instant::now();
                assert!(matches!(
                    crate::bus::couriers::federation::submit_task_classified_until(
                        &context,
                        envelope.clone(),
                        Some(route.clone()),
                        expired,
                    )
                    .await,
                    Err(crate::SdkError::TaskDeliveryTimeout)
                ));
                assert!(matches!(
                    crate::bus::couriers::federation::submit_task_classified_until(
                        &context,
                        envelope.clone(),
                        None,
                        expired,
                    )
                    .await,
                    Err(crate::SdkError::TaskDeliveryTimeout)
                ));
                assert!(io.output.try_recv().is_err(), "expired task submit must not transmit");

                // 3. With a free permit, submit_task_classified_until runs in CallClass::Priority and succeeds.
                drop(permits);
                let server = tokio::spawn(async move {
                    let Some(GatewayClientFrame::Submit { submit }) = io.output.recv().await else {
                        return Err("test: expected gateway Submit");
                    };
                    assert_eq!(submit.target_node.as_deref(), Some("b"));
                    let mut accepted =
                        entry("task-courier-priority", 1).map_err(|_| "test: entry")?;
                    accepted.envelope = submit.envelope;
                    send(&io, &GatewayServerFrame::Deliver { entry: accepted })
                        .map_err(|_| "test: reply")?;
                    Ok::<_, &'static str>(())
                });
                let submitted = crate::bus::couriers::federation::submit_task_classified_until(
                    &context,
                    envelope,
                    Some(route),
                    context.call_deadline(),
                )
                .await?;
                assert!(submitted.is_ok(), "expected accepted federated task submit");
                server.await??;
                handle.stop().await;
                Ok(())
            }),
        )
        .await
}
