// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Foreign updates are refused before the local producer can build a hashless delta carrier.
use super::*;
use crate::bus::runtime_tests;
use crate::client::native_test_support::Fixture as Native;
use crate::client::surface::SurfaceSender;
use crate::client::surface::test_support::{create_frame, text_snapshot};
#[test]
fn non_author_send_is_typed_before_delta_hash_construction()
-> Result<(), Box<dyn std::error::Error>> {
    let root = runtime_tests::root("surface-author-preflight");
    let author = Native::blocking_with_principal_at(
        root.child("author"),
        "author",
        "device-author",
        "author",
    )?;
    let reader = Native::blocking_with_principal_at(
        root.child("reader"),
        "reader",
        "device-reader",
        "reader",
    )?;
    let create = crate::SurfaceSendRequest::event(&create_frame(
        "thread",
        &text_snapshot("surface", "safe", ""),
    )?)?;
    let body: Send = serde_json::from_value(serde_json::to_value(&create)?)?;
    let raw = ramflux_protocol::decode_base64url(&create.wire_base64)?;
    let carrier = prepare_carrier(&author.client, &body, PayloadKind::Event, &raw, "surface")?;
    reader.client.persist_observed_identity_directory_now(&author.manifest)?;
    reader.client.account_db()?.persist_client_record(
        "conversation",
        "thread",
        &json!({"kind":"direct","participants":["reader","author"]}),
    )?;
    let outcome = reader
        .client
        .project_surface_message(
            "thread",
            "create",
            SurfaceSender {
                principal: "author",
                device: "device-author",
                envelope_id: "create",
                expires_at: None,
                group_epoch: None,
            },
            &carrier.bytes()?,
            false,
        )?
        .ok_or("projection")?;
    assert!(outcome.accepted);
    let before = reader.client.surface_get("surface", 0, None)?;
    let create_event = ramflux_protocol::SurfaceEvent::from_wire_bytes(&raw)?;
    let previous = ramflux_protocol::SurfaceState::validate_proof(&create_event)?;
    let mut update = previous.resync_frame()?;
    update.surface_version = 2;
    update.base_surface_hash = previous.hash().map(str::to_owned);
    update.fallback_text = None;
    update.resync = None;
    update.final_ = None;
    update.closed = None;
    update.metadata = None;
    update.a2ui =
        Some(ramflux_protocol::MutationMessage::new(ramflux_protocol::Mutation::DeleteSurface(
            ramflux_protocol::DeleteSurface { surface_id: "surface".into() },
        )));
    let mut update = crate::SurfaceSendRequest::event(&previous.prepare_event(update)?)?;
    update.author_principal_id = Some("author".into());
    let body: Send = serde_json::from_value(serde_json::to_value(&update)?)?;
    let raw = ramflux_protocol::decode_base64url(&update.wire_base64)?;
    let error = prepare_carrier(&reader.client, &body, PayloadKind::Event, &raw, "surface")
        .err()
        .ok_or("foreign carrier produced")?;
    assert_eq!(crate::bus::io::local_bus_error_body(&error).code, "not_author");
    assert_eq!(reader.client.surface_get("surface", 0, None)?, before);
    assert_eq!(reader.client.account_db()?.actor_state_usage("own-device/send/")?.0, 0);
    drop(reader);
    drop(author);
    Ok(())
}
