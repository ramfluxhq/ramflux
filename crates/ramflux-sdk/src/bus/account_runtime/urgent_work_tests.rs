// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use super::*;
use std::collections::VecDeque;
use std::time::Duration;

const TEST_DEADLINE: Duration = Duration::from_secs(30);

fn urgent_failed(generation: u64) -> AccountWork {
    AccountWork::Failed { generation, error: SdkError::NetworkingPending }
}

fn group_poll(generation: u64) -> AccountWork {
    let (reply, _rx) = tokio::sync::oneshot::channel();
    AccountWork::GroupPoll { generation, notices: Vec::new(), foreground: false, reply }
}

fn failed_generation(work: &AccountWork) -> Option<u64> {
    match work.peek() {
        AccountWork::Failed { generation, .. } => Some(*generation),
        _ => None,
    }
}

#[tokio::test(start_paused = true)]
async fn urgent_batch_preserves_deferred_fifo_skips_non_urgent_and_caps_deferred_growth()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::time::timeout(TEST_DEADLINE, async {
        let (sender, mut receiver) =
            crate::bus::connection_manager::WorkSender::channel_with_urgent(8);
        let mut deferred = VecDeque::from([
            group_poll(10),
            group_poll(11),
            group_poll(12),
            urgent_failed(1),
        ]);
        sender.send(group_poll(20)).await.map_err(|_| "send failed")?;
        sender.send(urgent_failed(2)).await.map_err(|_| "send failed")?;
        sender.send(group_poll(30)).await.map_err(|_| "send failed")?;
        sender.send(urgent_failed(3)).await.map_err(|_| "send failed")?;

        let batch = take_urgent_connection_batch(&mut deferred, &mut receiver);
        let generations: Vec<Option<u64>> = batch.iter().map(failed_generation).collect();
        assert_eq!(
            generations,
            vec![Some(1), Some(2), Some(3)],
            "urgent items must drain in strict FIFO across deferred and incoming even with >3 parked background items"
        );
        assert_eq!(deferred.len(), 5, "non-urgent items must remain parked in deferred");

        while deferred.len() < super::super::head_demand::URGENT_DEFERRED_CAP {
            deferred.push_back(group_poll(99));
        }
        sender.send(urgent_failed(4)).await.map_err(|_| "send failed")?;
        let capped = take_urgent_connection_batch(&mut deferred, &mut receiver);
        assert!(capped.is_empty(), "incoming scan must stop at URGENT_DEFERRED_CAP");
        assert_eq!(
            deferred.len(),
            super::super::head_demand::URGENT_DEFERRED_CAP,
            "deferred length must never exceed URGENT_DEFERRED_CAP"
        );
        let remaining = receiver.try_recv().ok();
        assert_eq!(
            remaining.as_ref().and_then(failed_generation),
            Some(4),
            "unscanned urgent item must remain intact in incoming"
        );
        Ok(())
    })
    .await?
}

#[tokio::test(start_paused = true)]
async fn head_demand_recv_preempts_non_urgent_deferred_with_urgent_and_preserves_fifo()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::time::timeout(TEST_DEADLINE, async {
        let (sender, mut receiver) =
            crate::bus::connection_manager::WorkSender::channel_with_urgent(8);
        let (_head_tx, mut head_rx) = tokio::sync::mpsc::channel(1);
        let mut deferred =
            VecDeque::from([group_poll(10), group_poll(11), group_poll(12), group_poll(13)]);
        sender.send(group_poll(20)).await.map_err(|_| "send failed")?;
        sender.send(urgent_failed(7)).await.map_err(|_| "send failed")?;

        let first = super::super::head_demand::recv(
            &mut deferred,
            &mut head_rx,
            &mut receiver,
            sender.urgent_waiting(),
        )
        .await
        .ok_or("expected urgent work")?;
        assert_eq!(
            failed_generation(&first),
            Some(7),
            "urgent item in incoming must preempt parked background items"
        );

        let mut drained = Vec::new();
        for _ in 0..5 {
            let item = super::super::head_demand::recv(
                &mut deferred,
                &mut head_rx,
                &mut receiver,
                sender.urgent_waiting(),
            )
            .await
            .ok_or("expected deferred background item")?;
            if let AccountWork::GroupPoll { generation, .. } = item.peek() {
                drained.push(*generation);
            }
        }
        assert_eq!(
            drained,
            vec![10, 11, 12, 13, 20],
            "deferred background items must drain in strict FIFO when no urgent item waits"
        );
        Ok(())
    })
    .await?
}

#[tokio::test(start_paused = true)]
async fn head_demand_recv_preserves_empty_deferred_startup_fifo_and_unblocks_full_two_slot_queue_when_deferred()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::time::timeout(TEST_DEADLINE, async {
        // Case 1 (Negative control / startup FIFO): when `deferred` is EMPTY, `recv` serves
        // `incoming` in natural FIFO order without scrambling startup items ahead of `EnsureDm`.
        let (sender, mut receiver) =
            crate::bus::connection_manager::WorkSender::channel_with_urgent(2);
        let (_head_tx, mut head_rx) = tokio::sync::mpsc::channel(1);
        let mut deferred = VecDeque::new();
        sender.send(group_poll(40)).await.map_err(|_| "send failed")?;
        sender.send(urgent_failed(8)).await.map_err(|_| "send failed")?;

        let first = super::super::head_demand::recv(
            &mut deferred,
            &mut head_rx,
            &mut receiver,
            sender.urgent_waiting(),
        )
        .await
        .ok_or("expected FIFO head when deferred is empty")?;
        assert!(
            matches!(first.peek(), AccountWork::GroupPoll { generation: 40, .. }),
            "empty deferred must preserve natural incoming FIFO order"
        );
        let second = super::super::head_demand::recv(
            &mut deferred,
            &mut head_rx,
            &mut receiver,
            sender.urgent_waiting(),
        )
        .await
        .ok_or("expected second item")?;
        assert_eq!(failed_generation(&second), Some(8));

        // Case 2 (Positive control): when `deferred` holds parked background work and both slots
        // of the 2-slot queue hold non-urgent items (including `EnsureDm`), a blocked urgent
        // sender is unblocked and prioritized ahead of all parked background items.
        deferred.push_back(group_poll(49));
        let (dm_tx, _dm_rx) = tokio::sync::oneshot::channel();
        sender
            .send(AccountWork::EnsureDm {
                generation: 50,
                anchor: None,
                manifest: None,
                class: crate::bus::connection_manager::CallClass::Bulk,
                reply: dm_tx,
            })
            .await
            .map_err(|_| "send failed")?;
        sender.send(group_poll(51)).await.map_err(|_| "send failed")?;
        let urgent_sender = sender.clone();
        let blocked_send = tokio::spawn(async move {
            let _ = urgent_sender.send(urgent_failed(9)).await;
        });
        while sender.urgent_waiting_count() == 0 {
            tokio::task::yield_now().await;
        }
        let preempted = super::super::head_demand::recv(
            &mut deferred,
            &mut head_rx,
            &mut receiver,
            sender.urgent_waiting(),
        )
        .await
        .ok_or("expected blocked urgent sender to be unblocked and prioritized")?;
        blocked_send.await?;
        assert_eq!(
            failed_generation(&preempted),
            Some(9),
            "recv must free the 2-slot queue and prioritize the blocked urgent sender when deferred is non-empty"
        );
        assert_eq!(deferred.len(), 3, "all three non-urgent items must remain parked in deferred");
        let d0 = super::super::head_demand::recv(
            &mut deferred,
            &mut head_rx,
            &mut receiver,
            sender.urgent_waiting(),
        )
        .await
        .ok_or("expected d0")?;
        let d1 = super::super::head_demand::recv(
            &mut deferred,
            &mut head_rx,
            &mut receiver,
            sender.urgent_waiting(),
        )
        .await
        .ok_or("expected d1")?;
        let d2 = super::super::head_demand::recv(
            &mut deferred,
            &mut head_rx,
            &mut receiver,
            sender.urgent_waiting(),
        )
        .await
        .ok_or("expected d2")?;
        assert!(matches!(d0.peek(), AccountWork::GroupPoll { generation: 49, .. }));
        assert!(matches!(d1.peek(), AccountWork::EnsureDm { generation: 50, .. }));
        assert!(matches!(d2.peek(), AccountWork::GroupPoll { generation: 51, .. }));
        Ok(())
    })
    .await?
}

#[tokio::test(start_paused = true)]
async fn deferred_mls_unlock_tracks_active_receive_pass_and_resets_cleanly()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::time::timeout(TEST_DEADLINE, async {
        let timeouts = crate::bus::runtime_limits::RuntimeTimeouts::default();
        let cfg = crate::bus::connection_manager::tests::config()?;
        let (handle, _io) = crate::bus::connection_manager::tests::seeded(cfg, timeouts);
        let ctx = handle.test_context();

        // Negative control: idle handle has neither active receive pass nor deferred flag.
        assert!(!handle.is_receive_or_call_active());
        assert!(!ctx.take_deferred_mls_unlock());

        // Positive control: nested ActiveReceivePass guards keep is_receive_or_call_active true
        // until the outer guard drops, and note/take/clear preserve one-shot deferred state.
        let pass_outer = handle.enter_receive_pass();
        assert!(handle.is_receive_or_call_active());
        {
            let _pass_inner = handle.enter_receive_pass();
            assert!(handle.is_receive_or_call_active());
            handle.note_deferred_mls_unlock();
        }
        assert!(
            handle.is_receive_or_call_active(),
            "outer ActiveReceivePass must keep receive active after inner guard drops"
        );
        drop(pass_outer);
        assert!(
            !handle.is_receive_or_call_active(),
            "dropping last ActiveReceivePass must clear receive-active state"
        );
        assert!(ctx.take_deferred_mls_unlock(), "deferred flag must round-trip once");
        assert!(!ctx.take_deferred_mls_unlock(), "take_deferred_mls_unlock must clear flag");

        handle.note_deferred_mls_unlock();
        ctx.clear_deferred_mls_unlock();
        assert!(!ctx.take_deferred_mls_unlock(), "clear_deferred_mls_unlock must reset stale flag");

        handle.stop().await;
        Ok(())
    })
    .await?
}
