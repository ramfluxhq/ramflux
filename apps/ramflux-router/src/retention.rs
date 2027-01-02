// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Router-owned retention updates durable rows and the live delivery projection together.
use crate::router_runtime::RouterHandle;
pub(crate) fn sweep(
    router: &RouterHandle,
    request: &ramflux_node_core::RetentionGcSweepRequest,
) -> anyhow::Result<ramflux_node_core::RetentionGcSweepResponse> {
    anyhow::ensure!(request.owner_service == "router", "retention owner mismatch");
    // A skewed or faulty retention peer can never make this node delete early.
    let now = i64::try_from(request.effective_now())?;
    if !request.dry_run {
        let changed = router.state().sweep_delivery_retention(now);
        let due = router.state().take_retention_checkpoints();
        if let Err(error) = router.store().retain_cursor_checkpoints(&due) {
            // Never drop a watermark: the next sweep retries these cursors.
            router.state().requeue_retention_checkpoints(&due);
            return Err(error.into());
        }
        if changed > 0 {
            router.state().persist_identity_registry(router.store())?;
        }
    }
    let removed = router.store().sweep_delivery_retention(now, request.dry_run)?;
    Ok(request.response(u64::try_from(removed)?))
}
pub(crate) fn start(router: std::sync::Arc<RouterHandle>) {
    if let Err(error) = ramflux_node_core::spawn_service_worker("router-retention", move |_| {
        let initial = ramflux_node_core::RetentionGcSweepRequest {
            owner_service: "router".into(),
            sweep_id: "router-startup".into(),
            now: ramflux_node_core::now_unix_seconds(),
            dry_run: false,
        };
        if let Err(error) = sweep(&router, &initial) {
            tracing::warn!(%error, "initial router retention sweep deferred");
        }
        while ramflux_node_core::service_shutdown_sleep(std::time::Duration::from_secs(30)) {
            let request = ramflux_node_core::RetentionGcSweepRequest {
                owner_service: "router".into(),
                sweep_id: "router-periodic".into(),
                now: ramflux_node_core::now_unix_seconds(),
                dry_run: false,
            };
            if let Err(error) = sweep(&router, &request) {
                tracing::warn!(%error,"router retention deferred");
            }
        }
    }) {
        tracing::error!(%error, "router retention worker unavailable");
    }
}
