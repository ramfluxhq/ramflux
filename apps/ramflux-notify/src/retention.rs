// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Wakes and provider diagnostics have independent bounded retention lifetimes.
pub(crate) fn start(
    store: std::sync::Arc<ramflux_node_core::NotifyRedbStore>,
) -> Result<(), ramflux_node_core::NodeCoreError> {
    store.sweep_retention(ramflux_node_core::now_unix_seconds())?;
    let revocations = std::sync::Arc::clone(&store);
    ramflux_node_core::spawn_service_worker("notify-route-revocation", move |_| {
        while ramflux_node_core::service_shutdown_sleep(std::time::Duration::from_secs(30)) {
            if let Err(error) = revocations.sweep_push_route_revocations() {
                tracing::warn!(%error, "push route revocation sweep deferred");
            }
        }
    })
    .map_err(|error| ramflux_node_core::NodeCoreError::ItestHttp(error.to_string()))?;
    ramflux_node_core::spawn_service_worker("notify-retention", move |_| {
        let mut last_logged_pending: usize = 0;
        while ramflux_node_core::service_shutdown_sleep(std::time::Duration::from_secs(30)) {
            match store.sweep_retention(ramflux_node_core::now_unix_seconds()) {
                Ok(removed) => {
                    let pending_wakes = store.pending_wake_count().unwrap_or(0);
                    let wal_counts = store.notify_wal_pending_counts(4096);
                    let pending_wal_entries: usize = wal_counts
                        .iter()
                        .map(|shard| shard.counts.queue_entry_count)
                        .fold(0usize, usize::saturating_add);
                    let pending_wal_raw: usize = wal_counts
                        .iter()
                        .map(|shard| shard.counts.raw_wake_count)
                        .fold(0usize, usize::saturating_add);
                    let total_pending = pending_wakes
                        .saturating_add(pending_wal_entries)
                        .saturating_add(pending_wal_raw);
                    if removed > 0 || total_pending > 0 || last_logged_pending > 0 {
                        tracing::info!(
                            removed,
                            pending_wakes,
                            pending_wal_entries,
                            pending_wal_raw,
                            "notify retention sweep"
                        );
                        last_logged_pending = total_pending;
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "notify retention deferred");
                }
            }
        }
    })
    .map_err(|error| ramflux_node_core::NodeCoreError::ItestHttp(error.to_string()))?;
    Ok(())
}
