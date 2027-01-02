// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Finished import receipts use the existing account operation journal and erasure bindings.

use super::{
    BeginBody, CODE_DUPLICATE, CODE_LAYOUT_INVALID, Job, Refusal, SdkError, Value, group_now, json,
    message_media,
};
use ramflux_storage::{OperationLookup, StorageError};

fn identity(import_id: &str) -> (String, String) {
    let fingerprint = ramflux_crypto::blake3_256_base64url(
        "ramflux.attachment.import.completion.v1",
        import_id.as_bytes(),
    );
    (format!("attachment-import-completion/{fingerprint}"), fingerprint)
}

pub(super) fn save(
    client: &crate::RamfluxClient,
    import_id: &str,
    job: &Job,
) -> Result<Value, SdkError> {
    let response = json!({"import_id": import_id, "state": "finished"});
    let media = if job.group_scope.is_none() {
        Some(message_media(client, &job.message_id, job.index)?)
    } else {
        None
    };
    let receipt = json!({
        "message_id": job.message_id,
        "index": job.index,
        "group_id": job.group_scope.as_ref().map(|scope| ramflux_protocol::encode_base64url(scope.group)),
        "post_id": job.group_scope.as_ref().map(|scope| ramflux_protocol::encode_base64url(scope.post)),
        "object_id": media.as_ref().map(|media| &media.object_id),
        "media_hash": media.as_ref().map(media_hash),
        "response": response,
    });
    let db = client.account_db()?;
    let (key, fingerprint) = identity(import_id);
    db.join_write(|| -> Result<(), SdkError> {
        super::super::retire::barrier_db(db, &job.message_id)?;
        db.reserve_operation(&key, &fingerprint, "attachment.import.finish")?;
        db.bind_operation_objects(&key, &receipt)?;
        db.complete_operation(&key, &receipt)?;
        Ok(())
    })?;
    Ok(response)
}

pub(super) async fn replay(
    account: &crate::bus::state::LocalBusAccountState,
    import_id: &str,
    selector: Option<&BeginBody>,
) -> Result<Option<Value>, SdkError> {
    let (key, fingerprint) = identity(import_id);
    let receipt = match account.client.account_db()?.lookup_operation(&key, &fingerprint)? {
        OperationLookup::Absent => return Ok(None),
        OperationLookup::Completed(receipt) => receipt,
        OperationLookup::Pending => {
            return Err(StorageError::OperationReconciliationRequired { key }.into());
        }
        OperationLookup::Mismatch => return Err(Refusal::new(CODE_DUPLICATE).into()),
    };
    if receipt.get("object_erased").and_then(Value::as_bool) == Some(true) {
        return Err(SdkError::ObjectErased);
    }
    let message = receipt.get("message_id").and_then(Value::as_str).ok_or_else(layout)?;
    let index = receipt.get("index").and_then(Value::as_u64).ok_or_else(layout)?;
    if selector.is_some_and(|body| body.message_id != message || body.index != index) {
        return Err(Refusal::new(CODE_DUPLICATE).into());
    }
    super::super::retire::barrier(&account.client, message)?;
    check_scope(account, &receipt, message, index).await?;
    let response = receipt.get("response").ok_or_else(layout)?;
    if response.get("import_id").and_then(Value::as_str) != Some(import_id)
        || response.get("state").and_then(Value::as_str) != Some("finished")
    {
        return Err(layout());
    }
    Ok(Some(response.clone()))
}

async fn check_scope(
    account: &crate::bus::state::LocalBusAccountState,
    receipt: &Value,
    message: &str,
    index: u64,
) -> Result<(), SdkError> {
    match (
        receipt.get("group_id").and_then(Value::as_str),
        receipt.get("post_id").and_then(Value::as_str),
    ) {
        (Some(group), Some(post)) => {
            let group = crate::mls::group::parse_id(group)?;
            let post = crate::mls::group::parse_id16(post)?;
            if super::super::offline_cache::has_live_plane(account) {
                super::super::group_import::require_reader(account, &group, group_now()?).await?;
            } else {
                super::super::offline_cache::local_group_reader_gate(
                    &account.client,
                    &group,
                    &post,
                )?;
            }
            let mut slot = None;
            let runtime = account.client.mls_runtime(&mut slot)?;
            crate::mls::group::GroupEngine::new(&account.client, runtime)
                .media_handle_gate(&group, &post)?;
        }
        (None, None) => {
            let media = message_media(&account.client, message, index)?;
            if receipt.get("media_hash").and_then(Value::as_str)
                != Some(media_hash(&media).as_str())
            {
                return Err(Refusal::new(CODE_DUPLICATE).into());
            }
            account.client.account_db()?.check_object_access(&media.object_id)?;
        }
        _ => return Err(layout()),
    }
    Ok(())
}

fn media_hash(media: &ramflux_protocol::message::MediaRef) -> String {
    ramflux_crypto::blake3_256_base64url(
        "ramflux.attachment.import.media.v1",
        &prost::Message::encode_to_vec(media),
    )
}

fn layout() -> SdkError {
    Refusal::new(CODE_LAYOUT_INVALID).into()
}
