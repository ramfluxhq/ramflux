// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Prepared group media: one durable post operation, native uploads, then MLS publication.

use crate::SdkError;
use crate::attachment_send::group_bundle::{FileDescriptor, GroupMediaBundle};
use crate::attachment_send::group_journal::PostRecord;
use crate::attachment_send::group_publish::{self, Job};
use crate::attachment_send::upload::{JournalCall, JournalSink};
use crate::attachment_send::{self, Phase, Refusal, Row};
use crate::bus::protocol::LocalBusFrame;
use crate::bus::state::LocalBusAccountState;
use crate::mls::group::{GroupEngine, MediaPolicy, NativePost, SendState};
use serde_json::Value;
use std::sync::Arc;

pub(super) async fn send(
    account: &mut LocalBusAccountState,
    request: &LocalBusFrame,
    now: u64,
) -> Result<Value, SdkError> {
    let error = match Box::pin(drive(account, request, now)).await {
        Ok(body) => {
            if let Some(gid) = request.body.get("group_id").and_then(Value::as_str)
                && let Ok(parsed) = crate::mls::group::parse_id(gid)
            {
                let _ = account
                    .client
                    .account_db()?
                    .unhide_conversation(&format!("mls:{}", crate::mls::group::b64_id(&parsed)))?;
            }
            return Ok(body);
        }
        Err(error) => error,
    };
    let reason = match &error {
        SdkError::LocalBusRefused { code, .. } => match code.as_str() {
            "expired" => "attachment_expired",
            "attachment_deleted" => "attachment_revoked",
            "layout_invalid" => "layout_invalid",
            _ => return Err(error),
        },
        _ => return Err(error),
    };
    let Some(operation) = request.operation_id.as_deref() else { return Err(error) };
    let Some(mut record) = PostRecord::existing(account.client.account_db()?, operation)? else {
        return Err(error);
    };
    if record.log_seq.is_some() || record.delete_requested {
        return Err(error);
    }
    record.failure = Some(reason.to_owned());
    record.fence();
    record.save(account.client.account_db()?)?;
    let group = crate::mls::group::parse_id(&record.group_id)?;
    let mut slot = None;
    let runtime = account.client.mls_runtime(&mut slot)?;
    GroupEngine::new(&account.client, runtime).media_failed(&group, &record.post_id, reason)?;
    state(
        account,
        &group,
        &crate::mls::group::b64_id(&record.post_id),
        &SendState::Failed { reason: reason.to_owned() },
        now_ms()?,
    )
}

async fn drive(
    account: &mut LocalBusAccountState,
    request: &LocalBusFrame,
    now: u64,
) -> Result<Value, SdkError> {
    let group_text = request.body.get("group_id").and_then(Value::as_str).ok_or_else(layout)?;
    let group = crate::mls::group::parse_id(group_text)?;
    let group_text = crate::mls::group::b64_id(&group);
    let account_id = crate::bus::io::request_account_id(request)?;
    let caption = match request.body.get("text") {
        Some(Value::Null) | None => "",
        Some(value) => value.as_str().ok_or_else(layout)?,
    };
    validate(account, &group, &request.body)?;
    attachment_send::bus::ensure_headless_authority(account).await?;
    let current = policy(account, &group, None, now).await?;
    let (job, mut calls) = Job::capture(account, account_id, caption, &group)?;
    let job = Arc::new(job);
    let operation = request
        .operation_id
        .as_deref()
        .filter(|key| !key.is_empty() && key.len() <= 256)
        .ok_or_else(|| {
            Refusal::because_of("operation_id_required", "group.send media requires operation_id")
        })?;
    let mut record = PostRecord::load_or_create(
        account.client.account_db()?,
        &job.store,
        operation,
        &group_text,
        &request.body,
        current.epoch,
    )?;
    if record.delete_requested {
        return Err(Refusal::new(attachment_send::CODE_CANCELLED).into());
    }
    job.bind_prepares(&group, &record.prepares)?;
    let post = crate::mls::group::b64_id(&record.post_id);
    let current = policy(account, &group, Some(&post), now).await?;
    if let Some(seq) = current.accepted_log_seq.or(record.log_seq) {
        record.log_seq = Some(seq);
        if !record.delete_requested {
            record.settle();
        }
        record.save(account.client.account_db()?)?;
        admit(&job, &record)?;
        return state(account, &group, &post, &SendState::Sent { log_seq: seq }, now);
    }
    if let Some(reason) = &record.failure {
        return state(account, &group, &post, &SendState::Failed { reason: reason.clone() }, now);
    }
    if record.is_fenced() {
        return Err(Refusal::new(attachment_send::CODE_CANCELLED).into());
    }
    let rows = record.rows(&job.store)?;
    group_publish::preflight(&job, &rows)?;
    if let Some(held) = current.held {
        return state(account, &group, &post, &held, now);
    }
    if rows
        .iter()
        .any(|row| !matches!(row.phase, Phase::Committed | Phase::Granted | Phase::Admitted))
    {
        let mut slot = None;
        let runtime = account.client.mls_runtime(&mut slot)?;
        GroupEngine::new(&account.client, runtime).media_uploading(&group, &record.post_id)?;
    }
    let rows = upload(account, &job, rows, &mut calls).await?;

    Box::pin(publish(account, request, &job, &mut record, &rows, &mut calls)).await
}

async fn publish(
    account: &LocalBusAccountState,
    request: &LocalBusFrame,
    job: &Arc<Job>,
    record: &mut PostRecord,
    rows: &[Row],
    calls: &mut tokio::sync::mpsc::Receiver<JournalCall>,
) -> Result<Value, SdkError> {
    let group_text = record.group_id.clone();
    let group = crate::mls::group::parse_id(&group_text)?;
    let post = crate::mls::group::b64_id(&record.post_id);
    let caption = request.body.get("text").and_then(Value::as_str).unwrap_or_default();
    for _ in 0..2 {
        let now = now_ms()?;
        let fresh = policy(account, &group, Some(&post), now).await?;
        if let Some(seq) = fresh.accepted_log_seq {
            record.log_seq = Some(seq);
            record.save(account.client.account_db()?)?;
            admit(job, record)?;
            return state(account, &group, &post, &SendState::Sent { log_seq: seq }, now);
        }
        if let Some(held) = fresh.held {
            return state(account, &group, &post, &held, now);
        }
        if fresh.epoch != record.post_epoch {
            if record.submitted && fresh.floor_seq > record.base_seq.saturating_add(1) {
                return Err(SdkError::Mls {
                    code: "reconciliation_required",
                    detail: "post acceptance unknown".into(),
                });
            }
            if !replace_metadata(account, job, record, fresh.epoch).await? {
                return state(
                    account,
                    &group,
                    &post,
                    &SendState::Queued { reason: "catching_up".into() },
                    now,
                );
            }
        }
        let _metadata_budget = group_publish::metadata_budget()?;
        ensure_file_grants(account, job, rows, record).await?;
        let files = descriptors(job, rows, record)?;
        let bundle = GroupMediaBundle {
            group_id: group_text.clone(),
            post_id: post.clone(),
            post_epoch: record.post_epoch,
            caption: caption.to_owned(),
            files,
        };
        group_publish::remember_owned(
            account.client.account_db()?,
            job,
            rows,
            &bundle,
            &record.read_seed,
        )?;
        let locator = prepare_metadata(account, job, record, &bundle, calls).await?;
        record.locator = Some(locator.clone());
        record.save(account.client.account_db()?)?;
        bind(account, job, record)?;

        let fresh = policy(account, &group, Some(&post), now_ms()?).await?;
        if let Some(held) = fresh.held {
            return state(account, &group, &post, &held, now_ms()?);
        }
        if fresh.epoch != record.post_epoch {
            continue;
        }
        // The metadata upload and policy refresh may outlast an earlier file lease.
        descriptors(job, rows, record)?;
        record.base_seq = fresh.log_seq;
        record.submitted = true;
        record.save(account.client.account_db()?)?;
        return submit(account, request, job, record, bundle, locator).await;
    }
    state(account, &group, &post, &SendState::Queued { reason: "catching_up".into() }, now_ms()?)
}

async fn prepare_metadata(
    account: &LocalBusAccountState,
    job: &Arc<Job>,
    record: &mut PostRecord,
    bundle: &GroupMediaBundle,
    calls: &mut tokio::sync::mpsc::Receiver<JournalCall>,
) -> Result<attachment_send::group_bundle::Locator, SdkError> {
    let body = bundle.encode()?;
    let metadata = if let Some(id) = &record.metadata_prepare {
        job.store.load(id)?
    } else {
        let operation = format!(
            "group-metadata/{}/{}/{}",
            blake3::hash(record.operation_id.as_bytes()).to_hex(),
            record.attempt,
            record.post_epoch
        );
        let row = group_publish::begin_metadata(
            &job.store,
            &record.group_id,
            &operation,
            &body,
            attachment_send::unix_now()?,
        )?;
        record.metadata_prepare = Some(row.prepare_id.clone());
        record.save(account.client.account_db()?)?;
        row
    };
    let metadata =
        upload_inline(account, job, vec![metadata], calls).await?.pop().ok_or_else(layout)?;
    ensure_metadata_grant(account, job, &metadata, record).await?;
    let grant = record.metadata_grant.as_ref().ok_or_else(layout)?;
    let descriptor =
        group_publish::descriptor(&job.input()?, &metadata, grant, &record.read_seed, &job.pin)?;
    let locator =
        group_publish::locator(&descriptor, &metadata, &record.read_seed, bundle.files.len())?;
    Ok(locator)
}

async fn submit(
    account: &LocalBusAccountState,
    request: &LocalBusFrame,
    job: &Job,
    record: &mut PostRecord,
    bundle: GroupMediaBundle,
    locator: attachment_send::group_bundle::Locator,
) -> Result<Value, SdkError> {
    let group = crate::mls::group::parse_id(&record.group_id)?;
    let mut slot = None;
    let runtime = account.client.mls_runtime(&mut slot)?;
    let engine = GroupEngine::new(&account.client, runtime);
    let result = engine
        .send_native_media_json(
            &group,
            NativePost {
                post_id: record.post_id,
                epoch: record.post_epoch,
                locator,
                bundle,
                base_seq: record.base_seq,
            },
            &request.body,
            now_ms()?,
        )
        .await;
    crate::mls::group::journal_events(&account.client, &engine.take_events())?;
    let result = result?;
    if result.get("state").and_then(Value::as_str) == Some("sent") {
        record.log_seq = result.pointer("/params/log_seq").and_then(Value::as_u64);
        record.save(account.client.account_db()?)?;
        admit(job, record)?;
    }
    Ok(result)
}

async fn upload(
    account: &mut LocalBusAccountState,
    job: &Arc<Job>,
    rows: Vec<Row>,
    calls: &mut tokio::sync::mpsc::Receiver<JournalCall>,
) -> Result<Vec<Row>, SdkError> {
    if account.attachment_send.parking
        && rows
            .iter()
            .any(|row| !matches!(row.phase, Phase::Committed | Phase::Granted | Phase::Admitted))
    {
        let job = Arc::clone(job);
        let worker = tokio::task::spawn_blocking(move || {
            let _ = job.input().and_then(|input| attachment_send::upload_all(&input, &rows));
        });
        let (_, empty) = JournalSink::channel();
        account.attachment_send.upload =
            Some(crate::bus::account_runtime::attachment_sends::ParkedUpload {
                worker,
                calls: std::mem::replace(calls, empty),
            });
        return Err(Refusal::new(crate::bus::account_runtime::attachment_sends::PARKED).into());
    }
    upload_inline(account, job, rows, calls).await
}

async fn upload_inline(
    account: &LocalBusAccountState,
    job: &Arc<Job>,
    rows: Vec<Row>,
    calls: &mut tokio::sync::mpsc::Receiver<JournalCall>,
) -> Result<Vec<Row>, SdkError> {
    let job = Arc::clone(job);
    let mut worker =
        tokio::task::spawn_blocking(move || attachment_send::upload_all(&job.input()?, &rows));
    super::attachment_prepare::serve_journal(account, calls, &mut worker).await
}

async fn ensure_file_grants(
    account: &LocalBusAccountState,
    job: &Arc<Job>,
    rows: &[Row],
    record: &mut PostRecord,
) -> Result<(), SdkError> {
    if record.grants.is_empty() {
        let public =
            ed25519_dalek::SigningKey::from_bytes(&record.read_seed).verifying_key().to_bytes();
        record.grants = rows
            .iter()
            .map(|row| group_publish::plan(&job.input()?, row, public))
            .collect::<Result<_, Refusal>>()?;
        record.save(account.client.account_db()?)?;
    }
    if record.grants.len() != rows.len() {
        return Err(layout().into());
    }
    for (index, row) in rows.iter().enumerate() {
        let grant = record.grants.get(index).ok_or_else(layout)?;
        if grant.capability.is_some() {
            continue;
        }
        let (job, row, planned) = (Arc::clone(job), row.clone(), grant.clone());
        let capability =
            blocking(move || group_publish::register(&job.input()?, &row, &planned)).await?;
        record.grants.get_mut(index).ok_or_else(layout)?.capability = Some(capability);
        record.save(account.client.account_db()?)?;
    }
    Ok(())
}

async fn ensure_metadata_grant(
    account: &LocalBusAccountState,
    job: &Arc<Job>,
    row: &Row,
    record: &mut PostRecord,
) -> Result<(), SdkError> {
    if record.metadata_grant.is_none() {
        let public =
            ed25519_dalek::SigningKey::from_bytes(&record.read_seed).verifying_key().to_bytes();
        record.metadata_grant = Some(group_publish::plan(&job.input()?, row, public)?);
        record.save(account.client.account_db()?)?;
    }
    let planned = record.metadata_grant.as_ref().ok_or_else(layout)?;
    if planned.capability.is_none() {
        let (job, row, planned) = (Arc::clone(job), row.clone(), planned.clone());
        let capability =
            blocking(move || group_publish::register(&job.input()?, &row, &planned)).await?;
        record.metadata_grant.as_mut().ok_or_else(layout)?.capability = Some(capability);
        record.save(account.client.account_db()?)?;
    }
    Ok(())
}

fn descriptors(
    job: &Job,
    rows: &[Row],
    record: &PostRecord,
) -> Result<Vec<FileDescriptor>, SdkError> {
    rows.iter()
        .zip(&record.grants)
        .map(|(row, grant)| {
            group_publish::descriptor(&job.input()?, row, grant, &record.read_seed, &job.pin)
                .map_err(SdkError::from)
        })
        .collect()
}

fn bind(account: &LocalBusAccountState, job: &Job, record: &PostRecord) -> Result<(), SdkError> {
    let rows = record.rows(&job.store)?;
    group_publish::bind_before_post(
        account,
        &job.pin,
        &record.message_id(),
        &rows,
        &record.grants,
    )?;
    if let (Some(id), Some(grant)) = (&record.metadata_prepare, &record.metadata_grant) {
        group_publish::bind_before_post(
            account,
            &job.pin,
            &record.metadata_message_id(),
            &[job.store.load(id)?],
            std::slice::from_ref(grant),
        )?;
    }
    Ok(())
}

async fn replace_metadata(
    account: &LocalBusAccountState,
    job: &Arc<Job>,
    record: &mut PostRecord,
    epoch: u64,
) -> Result<bool, SdkError> {
    if let Some(id) = record.metadata_prepare.clone() {
        let row = job.store.load(&id)?;
        if record.metadata_grant.is_some() {
            ensure_metadata_grant(account, job, &row, record).await?;
            let grant = record.metadata_grant.as_ref().ok_or_else(layout)?;
            group_publish::bind_before_post(
                account,
                &job.pin,
                &record.metadata_message_id(),
                std::slice::from_ref(&row),
                std::slice::from_ref(grant),
            )?;
            if !group_publish::retire_attempt(
                account,
                &job.pin,
                Arc::clone(&job.plane),
                &record.metadata_message_id(),
            )
            .await?
            {
                return Ok(false);
            }
        } else {
            let job = Arc::clone(job);
            blocking(move || group_publish::abandon_metadata(&job, &row)).await?;
        }
        job.store.retire_and_wipe(&id)?;
    }
    record.attempt = record.attempt.checked_add(1).ok_or_else(layout)?;
    // A retained, fully reconciled log proved no prior publication. Keep the post's
    // original audience and file grants: retiring their last reference erases the payload.
    record.post_epoch = epoch;
    record.metadata_prepare = None;
    record.metadata_grant = None;
    record.locator = None;
    record.submitted = false;
    record.save(account.client.account_db()?)?;
    Ok(true)
}

fn admit(job: &Job, record: &PostRecord) -> Result<(), SdkError> {
    let mut rows = record.rows(&job.store)?;
    if let Some(id) = &record.metadata_prepare {
        rows.push(job.store.load(id)?);
    }
    group_publish::admit(&job.store, &rows)?;
    Ok(())
}

async fn policy(
    account: &LocalBusAccountState,
    group: &[u8; 32],
    post: Option<&str>,
    now: u64,
) -> Result<MediaPolicy, SdkError> {
    let mut slot = None;
    let runtime = account.client.mls_runtime(&mut slot)?;
    let engine = GroupEngine::new(&account.client, runtime);
    let result = engine.media_policy(group, post, now).await;
    crate::mls::group::journal_events(&account.client, &engine.take_events())?;
    result
}

fn state(
    account: &LocalBusAccountState,
    group: &[u8; 32],
    post: &str,
    state: &SendState,
    now: u64,
) -> Result<Value, SdkError> {
    let mut slot = None;
    let runtime = account.client.mls_runtime(&mut slot)?;
    GroupEngine::new(&account.client, runtime).media_state_json(group, post, state, now)
}

fn validate(
    account: &LocalBusAccountState,
    group: &[u8; 32],
    body: &Value,
) -> Result<(), SdkError> {
    let mut slot = None;
    let runtime = account.client.mls_runtime(&mut slot)?;
    GroupEngine::new(&account.client, runtime).validate_media_input(group, body)
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, Refusal> + Send + 'static,
) -> Result<T, SdkError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| Refusal::new(attachment_send::CODE_CANCELLED))?
        .map_err(SdkError::from)
}
fn now_ms() -> Result<u64, SdkError> {
    crate::push_keyset::unix_millis_now().ok_or_else(|| layout().into())
}
fn layout() -> Refusal {
    Refusal::new(attachment_send::CODE_LAYOUT_INVALID)
}
