// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Real supervisor ingress must refuse before even looking up the requested account.
use super::{state::LocalBusConnectionState, supervisor::Supervisor};
use crate::{LocalBusConfig, LocalBusFrame, SdkError};
use ramflux_storage::local_search::SearchError;

#[tokio::test(flavor = "current_thread")]
async fn local_search_generation_zero_ingress_is_inert() -> Result<(), Box<dyn std::error::Error>> {
    tokio::task::LocalSet::new()
        .run_until(tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let directory = tempfile::TempDir::new()?;
            let supervisor = Supervisor::new(LocalBusConfig::new(
                directory.path().join("bus.sock"),
                directory.path(),
            ))?;
            let (outbound, _receive) = tokio::sync::mpsc::channel(1);
            let connection = LocalBusConnectionState::new(42, outbound);
            for (method, body) in [
                ("search.query", serde_json::json!({"request_id":"r1","query":"secretcanary"})),
                ("search.index.rebuild", serde_json::json!({"job_id":"j1"})),
                ("search.index.status", serde_json::json!({})),
            ] {
                let mut request = LocalBusFrame::request(
                    "request",
                    Some("account-that-must-not-be-opened".into()),
                    "ramflux.sdk.v1",
                    method,
                    body,
                );
                request.operation_id = Some("must-not-create-receipt".into());
                assert!(
                    matches!(
                        supervisor.request(request, &connection).await,
                        Err(SdkError::Search(SearchError::AccountLocked))
                    ),
                    "unopened account search must fail closed with AccountLocked before creating any db tree"
                );
            }
            assert!(
                !directory.path().join("accounts").exists(),
                "unopened search ingress must not create an account database tree"
            );
            Ok::<_, Box<dyn std::error::Error>>(())
        }))
        .await??;
    Ok(())
}
