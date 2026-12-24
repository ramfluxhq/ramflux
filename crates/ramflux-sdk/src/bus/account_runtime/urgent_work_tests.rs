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
        let (sender, mut receiver) = crate::bus::connection_manager::WorkSender::channel(8);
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
        let (sender, mut receiver) = crate::bus::connection_manager::WorkSender::channel(8);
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
async fn head_demand_recv_preempts_from_empty_deferred_and_unblocks_full_two_slot_queue()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::time::timeout(TEST_DEADLINE, async {
        // Case 1: `deferred` starts EMPTY and the 2-slot queue holds [non-urgent, urgent].
        let (sender, mut receiver) = crate::bus::connection_manager::WorkSender::channel(2);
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
        .ok_or("expected urgent work ahead of non-urgent head")?;
        assert_eq!(
            failed_generation(&first),
            Some(8),
            "urgent item at slot 1 must preempt non-urgent item at slot 0 even when deferred starts empty"
        );
        let second = super::super::head_demand::recv(
            &mut deferred,
            &mut head_rx,
            &mut receiver,
            sender.urgent_waiting(),
        )
        .await
        .ok_or("expected parked non-urgent item")?;
        assert!(
            matches!(second.peek(), AccountWork::GroupPoll { generation: 40, .. }),
            "parked non-urgent item must drain once urgent queue is empty"
        );

        // Case 2: `deferred` starts EMPTY, both slots of the 2-slot queue hold non-urgent items,
        // and an urgent sender is blocked in `WorkSender::send`.
        sender.send(group_poll(50)).await.map_err(|_| "send failed")?;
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
            "recv must free the 2-slot queue and prioritize the blocked urgent sender"
        );
        assert_eq!(deferred.len(), 2, "both non-urgent items must remain safely parked in deferred");
        Ok(())
    })
    .await?
}
