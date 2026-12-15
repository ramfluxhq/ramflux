// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Retry scheduling, typed error preservation and account lease isolation.
use super::*;

#[test]
fn busy_backoff_has_a_one_second_floor_a_sixteen_second_cap_and_jitter_at_the_cap() {
    for seconds in [1, 2, 4, 8, 16] {
        let backoff = Duration::from_secs(seconds);
        for random in [0, 1, u64::MAX] {
            let delay = jitter(backoff, random);
            assert!(delay >= Duration::from_secs(1));
            assert!(delay <= backoff);
            assert!(delay >= backoff * 3 / 4);
        }
    }
    assert_ne!(jitter(MAX_BACKOFF, 0), jitter(MAX_BACKOFF, 1));
}
#[tokio::test(start_paused = true)]
async fn all_busy_retries_stop_at_ninety_seconds_with_the_typed_refusal() {
    let started = Instant::now();
    let mut budget = Budget::new();
    let mut calls = 0;
    let result: Result<(), SdkError> = budget
        .until_ready(|| {
            calls += 1;
            std::future::ready(Err(busy()))
        })
        .await;
    assert!(matches!(result, Err(SdkError::CustodyNetwork(CustodyRefusal::Busy))));
    assert_eq!(started.elapsed(), RETRY_BUDGET);
    assert!((8..=20).contains(&calls));
}
#[tokio::test(start_paused = true)]
async fn a_stalled_attempt_is_a_typed_node_timeout_at_the_retry_deadline() {
    let mut budget = Budget::new();
    let started = Instant::now();
    let result: Result<(), SdkError> = budget.attempt(std::future::pending()).await;
    assert!(matches!(
        result,
        Err(SdkError::NodeTimeout { retry_after_ms: crate::node::NODE_RETRY_AFTER_MS })
    ));
    assert_eq!(started.elapsed(), RETRY_BUDGET);
}
#[tokio::test(start_paused = true)]
async fn scripted_busy_then_success_retries_but_binding_refusals_never_retry()
-> Result<(), SdkError> {
    let mut budget = Budget::new();
    let mut calls = 0;
    let value = budget
        .until_ready(|| {
            calls += 1;
            std::future::ready(if calls <= 3 { Err(busy()) } else { Ok(7) })
        })
        .await?;
    assert_eq!(value, 7);
    assert_eq!(calls, 4);
    let mut fatal = 0;
    let result: Result<(), SdkError> = budget
        .until_ready(|| {
            fatal += 1;
            std::future::ready(Err(CustodyRefusal::BindingRefused.into()))
        })
        .await;
    assert!(matches!(result, Err(SdkError::CustodyNetwork(CustodyRefusal::BindingRefused))));
    assert_eq!(fatal, 1);
    Ok(())
}
#[tokio::test(start_paused = true)]
async fn account_single_flight_is_shared_across_handles_and_released_on_cancellation()
-> Result<(), SdkError> {
    let root = tempfile::tempdir()?;
    for id in ["alice", "bob"] {
        std::fs::create_dir_all(root.path().join("custody_accounts").join(id))?;
    }
    let first = single_flight(root.path(), "alice", &mut Budget::new()).await?;
    let mut waiting_budget = Budget::new();
    let mut waiter = Box::pin(single_flight(root.path(), "alice", &mut waiting_budget));
    assert!(tokio::time::timeout(Duration::from_millis(30), &mut waiter).await.is_err());
    let bob = single_flight(root.path(), "bob", &mut Budget::new()).await?;
    drop(waiter);
    drop(first);
    let alice = single_flight(root.path(), "alice", &mut Budget::new()).await?;
    drop(alice);
    drop(bob);
    Ok(())
}

#[path = "retry_server_tests.rs"]
mod server;

#[test]
fn admission_error_is_busy_for_all_existing_predicates() {
    use ramflux_protocol::custody::{RetryHint, RetryScope};
    for code in [CustodyRefusal::Busy, CustodyRefusal::Capacity, CustodyRefusal::BindingRefused] {
        let error = SdkError::CustodyAdmission {
            code: code.clone(),
            retry: RetryHint::new(RetryScope::NodeCapacity, 2000),
        };
        assert_eq!(is_busy(&error), code == CustodyRefusal::Busy);
        assert_eq!(error.custody_refusal(), Some(code));
        assert!(error.capacity_hint().is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn admission_retry_records_last_reason_without_shortening_the_deadline()
-> Result<(), SdkError> {
    use ramflux_protocol::custody::{RetryHint, RetryScope};
    let mut retry = AdmissionRetry::default();
    let now = Instant::now();
    let long = RetryHint::new(RetryScope::NodeCapacity, 120_000);
    retry.record(&SdkError::CustodyAdmission { code: CustodyRefusal::Busy, retry: long }, now);
    let deadline = retry.not_before().ok_or(SdkError::CustodySetupInvalid)?;
    let short = RetryHint::new(RetryScope::PreAuthSource, 5000);
    retry.record(
        &SdkError::CustodyAdmission { code: CustodyRefusal::Capacity, retry: short },
        now + Duration::from_secs(10),
    );
    assert_eq!(retry.not_before(), Some(deadline));
    assert_eq!(retry.reason, Some(RetryReason::Capacity { hint: Some(short), capacity: None }));
    retry.record(&timeout(), now + Duration::from_secs(11));
    assert_eq!(retry.not_before(), Some(deadline));
    assert_eq!(retry.reason, Some(RetryReason::Timeout));
    Ok(())
}

#[test]
fn gateway_writer_busy_reconnect_retry_keeps_its_bounded_floor() {
    let mut retry = AdmissionRetry::default();
    let now = Instant::now();
    retry.record(&SdkError::GatewayWriterBusy, now);
    assert_eq!(retry.not_before(), Some(now + Duration::from_secs(1)));
    assert_eq!(retry.reason, Some(RetryReason::Busy { hint: None }));
}

#[tokio::test(start_paused = true)]
async fn admission_retry_timeout_backoff_doubles_from_one_to_thirty_seconds() -> Result<(), SdkError>
{
    let mut retry = AdmissionRetry::default();
    let expected_ranges = [
        (Duration::from_secs(1), Duration::from_secs(1)),
        (Duration::from_millis(1_500), Duration::from_secs(2)),
        (Duration::from_secs(3), Duration::from_secs(4)),
        (Duration::from_secs(6), Duration::from_secs(8)),
        (Duration::from_secs(12), Duration::from_secs(16)),
        (Duration::from_millis(22_500), Duration::from_secs(30)),
        (Duration::from_millis(22_500), Duration::from_secs(30)),
    ];
    for (attempt, (min_delay, max_delay)) in expected_ranges.into_iter().enumerate() {
        let now = Instant::now();
        let error = if attempt % 2 == 0 {
            timeout()
        } else {
            SdkError::NodeUnreachable {
                retry_after_ms: crate::node::NODE_RETRY_AFTER_MS,
                source: Box::new(timeout()),
            }
        };
        retry.record(&error, now);
        let until = retry.not_before().ok_or(SdkError::CustodySetupInvalid)?;
        let delay = until - now;
        assert!(
            (min_delay..=max_delay).contains(&delay),
            "test: attempt {attempt} delay {delay:?} outside [{min_delay:?}, {max_delay:?}]"
        );
        tokio::time::advance(delay).await;
    }
    retry.reset_attempts();
    assert_eq!(retry.not_before(), None, "test: expired transient deadline clears on reset");
    let now = Instant::now();
    retry.record(&timeout(), now);
    let reset_delay = retry.not_before().ok_or(SdkError::CustodySetupInvalid)? - now;
    assert_eq!(reset_delay, Duration::from_secs(1), "test: reset returns backoff to 1s");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn admission_retry_network_change_resets_transient_backoff_but_keeps_server_hints()
-> Result<(), SdkError> {
    use ramflux_protocol::custody::{CapacityHint, CapacityScope, RetryHint, RetryScope};
    let mut retry = AdmissionRetry::default();
    for step in 0..3 {
        let now = Instant::now();
        retry.record(&timeout(), now);
        if step < 2 {
            let delay = retry.not_before().ok_or(SdkError::CustodySetupInvalid)? - now;
            tokio::time::advance(delay).await;
        }
    }
    assert!(retry.not_before().is_some(), "test: transient backoff scheduled");
    retry.reset_on_network_change();
    assert_eq!(retry.not_before(), None, "test: network change clears transient timeout");
    assert_eq!(retry.reason, None);
    let now = Instant::now();
    retry.record(&timeout(), now);
    assert_eq!(
        retry.not_before().ok_or(SdkError::CustodySetupInvalid)? - now,
        Duration::from_secs(1),
        "test: network change resets attempt counter to 1s"
    );

    retry.record(&SdkError::GatewayWriterBusy, Instant::now());
    retry.reset_on_network_change();
    assert_eq!(retry.not_before(), None, "test: unhinted writer busy clears on network change");

    let hint = RetryHint::new(RetryScope::NodeCapacity, 60_000);
    retry.record(
        &SdkError::CustodyAdmission { code: CustodyRefusal::Busy, retry: hint },
        Instant::now(),
    );
    let hinted_deadline = retry.not_before();
    retry.reset_on_network_change();
    assert_eq!(
        retry.not_before(),
        hinted_deadline,
        "test: server RetryHint deadline must survive network change"
    );

    let mut capacity_retry = AdmissionRetry::default();
    let resets_at = crate::custody::capacity_hint::unix_now().saturating_add(120);
    capacity_retry.record(
        &SdkError::CustodyCapacity {
            capacity: CapacityHint { scope: CapacityScope::PrefixDaily, resets_at_unix: resets_at },
        },
        Instant::now(),
    );
    let capacity_deadline = capacity_retry.not_before();
    assert!(capacity_deadline.is_some(), "test: capacity hint sets deadline");
    capacity_retry.reset_on_network_change();
    assert_eq!(
        capacity_retry.not_before(),
        capacity_deadline,
        "test: server CapacityHint deadline must survive network change"
    );
    Ok(())
}
