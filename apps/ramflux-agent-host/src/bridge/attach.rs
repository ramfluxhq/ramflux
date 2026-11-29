// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Validated bridge file conversion through the account's existing SDK handles.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::time::Duration;
use zeroize::Zeroizing;

use crate::{AgentBus, Checkpoint, Error, Result, participant};

const CONVERSION_CHUNK: usize = 65_536;
const NAME_BYTES: usize = 255;

/// Effective plaintext limits supplied by the authoritative RF/PRX policy.
#[derive(Clone, Copy)]
pub struct Policy {
    pub file_bytes: u64,
    pub message_bytes: u64,
    pub files: u64,
}

impl Policy {
    /// Missing PRX limits are unrestricted; RF limits remain mandatory.
    #[must_use]
    pub fn intersect(self, prx: Option<Self>) -> Self {
        prx.map_or(self, |other| Self {
            file_bytes: self.file_bytes.min(other.file_bytes),
            message_bytes: self.message_bytes.min(other.message_bytes),
            files: self.files.min(other.files),
        })
    }

    /// Admit the complete plaintext file set before any transfer starts.
    /// # Errors
    /// Rejects arithmetic overflow or a file, message or count limit violation.
    pub fn check(self, lengths: impl IntoIterator<Item = u64>) -> Result<()> {
        let mut total = 0_u64;
        let mut files = 0_u64;
        for length in lengths {
            files = files.checked_add(1).ok_or(Error::Limit)?;
            total = total.checked_add(length).ok_or(Error::Limit)?;
            if files > self.files || length > self.file_bytes || total > self.message_bytes {
                return Err(Error::Limit);
            }
        }
        Ok(())
    }
}

/// The source message, rather than an arbitrary object id, owns conversion authority.
pub struct Scope<'a> {
    pub identity: &'a Checkpoint,
    pub conversation: &'a str,
    pub turn: &'a str,
    pub message: &'a str,
    pub revision: u64,
}

impl Scope<'_> {
    /// Confirm that this source and the agent's authority still match the admitted scope.
    /// # Errors
    /// Rejects identity loss, stale revisions and removed conversation access.
    pub async fn revalidate(&self, bus: &mut impl AgentBus) -> Result<()> {
        self.read_current(bus).await.map(|_| ())
    }

    async fn read_current(&self, bus: &mut impl AgentBus) -> Result<Value> {
        let mut identity = Checkpoint {
            account_id: self.identity.account_id.clone(),
            principal_id: self.identity.principal_id.clone(),
            device_id: self.identity.device_id.clone(),
            native_account: self.identity.native_account,
            ..Checkpoint::default()
        };
        participant::identity(bus, &mut identity, &self.identity.account_id).await?;
        if participant::conversation(bus, &identity, self.conversation)
            .await?
            .is_none()
        {
            return Err(Error::Unauthorized);
        }
        let message = crate::message_input::read(bus, self.conversation, self.message)
            .await?
            .ok_or(Error::Unauthorized)?;
        if message.get("revision").and_then(Value::as_u64) != Some(self.revision) {
            return Err(Error::Unauthorized);
        }
        Ok(message)
    }

    fn operation(&self, key: &str, stage: &str) -> Result<String> {
        let bytes = ramflux_protocol::canonical_json_bytes(&(
            &self.identity.account_id,
            self.conversation,
            self.message,
            self.revision,
            key,
            stage,
        ))
        .map_err(|_| Error::State)?;
        Ok(ramflux_protocol::hash_base64url(
            "ramflux.agent.bridge.file.v1",
            &bytes,
        ))
    }
}

pub struct Reply {
    conversation: String,
    turn: String,
    key: String,
    mime: String,
    name: String,
    bytes: Zeroizing<Vec<u8>>,
}

impl Reply {
    /// Inspect decoded dimensions before accepting the complete allocation.
    /// # Errors
    /// Rejects invalid base64, metadata, content signatures or effective plaintext limits.
    fn decode(params: &Value, policy: Policy) -> Result<Self> {
        const FIELDS: &[&str] = &[
            "conversation_id",
            "turn_id",
            "bytes_b64",
            "mime",
            "name",
            "idempotency_key",
        ];
        let object = params.as_object().ok_or(Error::EngineRejected)?;
        if object.keys().any(|key| !FIELDS.contains(&key.as_str())) {
            return Err(Error::EngineRejected);
        }
        let conversation = text(params, "conversation_id")?;
        let turn = text(params, "turn_id")?;
        let key = text(params, "idempotency_key")?;
        if key.len() > 256 {
            return Err(Error::EngineRejected);
        }
        let mime = text(params, "mime")?;
        let name = match params.get("name") {
            Some(Value::String(name)) => name.as_str(),
            None | Some(Value::Null) => "attachment",
            _ => return Err(Error::EngineRejected),
        };
        validate_metadata(name, mime)?;
        let encoded = params
            .get("bytes_b64")
            .and_then(Value::as_str)
            .ok_or(Error::EngineRejected)?;
        // Standard padded base64 has no whitespace and at most two trailing '=' bytes.
        if encoded.len() % 4 != 0 {
            return Err(Error::EngineRejected);
        }
        let padding = encoded
            .as_bytes()
            .iter()
            .rev()
            .take_while(|byte| **byte == b'=')
            .count();
        if padding > 2 {
            return Err(Error::EngineRejected);
        }
        let length = encoded
            .len()
            .checked_div(4)
            .and_then(|n| n.checked_mul(3))
            .and_then(|n| n.checked_sub(padding))
            .ok_or(Error::Limit)?;
        policy.check([u64::try_from(length).map_err(|_| Error::Limit)?])?;
        let bytes = Zeroizing::new(
            STANDARD
                .decode(encoded)
                .map_err(|_| Error::EngineRejected)?,
        );
        if bytes.len() != length {
            return Err(Error::EngineRejected);
        }
        validate_content(mime, &bytes)?;
        Ok(Self {
            conversation: conversation.to_owned(),
            turn: turn.to_owned(),
            key: key.to_owned(),
            mime: mime.to_owned(),
            name: name.to_owned(),
            bytes,
        })
    }
}

fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value
        .get(field)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or(Error::EngineRejected)
}

fn validate_metadata(name: &str, mime: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > NAME_BYTES
        || matches!(name, "." | "..")
        || name
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '/' | '\\'))
        || !matches!(
            mime,
            "image/png"
                | "image/jpeg"
                | "application/pdf"
                | "text/plain"
                | "application/octet-stream"
        )
    {
        return Err(Error::EngineRejected);
    }
    Ok(())
}

fn validate_content(mime: &str, bytes: &[u8]) -> Result<()> {
    let valid = match mime {
        "image/png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "image/jpeg" => bytes.starts_with(&[0xff, 0xd8, 0xff]),
        "application/pdf" => bytes.starts_with(b"%PDF-"),
        "text/plain" => std::str::from_utf8(bytes).is_ok(),
        "application/octet-stream" => true,
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(Error::EngineRejected)
    }
}

/// A completed SDK prepare; its send must be durably staged before submission.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Prepared {
    pub operation: String,
    pub body: Value,
    pub prepare_id: String,
    pub generation: u64,
    binding: Binding,
}

async fn prepare_reply(
    bus: &mut impl AgentBus,
    scope: &Scope<'_>,
    reply: &Reply,
    policy: Policy,
) -> Result<Prepared> {
    policy.check([u64::try_from(reply.bytes.len()).map_err(|_| Error::Limit)?])?;
    if reply.conversation != scope.conversation || reply.turn != scope.turn {
        return Err(Error::Unauthorized);
    }
    scope.revalidate(bus).await?;
    let operation = scope.operation(&reply.key, "prepare")?;
    let result = bus
        .request(
            "attachment.prepare.begin",
            json!({
                "operation_id":operation,"kind":"dm","peer":scope.conversation,
                "file_name":reply.name,"mime":reply.mime,
            }),
            Some(&operation),
        )
        .await?;
    let prepare_id = text(&result, "prepare_id")?.to_owned();
    let generation = result
        .get("generation")
        .and_then(Value::as_u64)
        .ok_or(Error::State)?;
    let converted = async {
        fill_prepare(bus, scope, reply, &result, &prepare_id).await?;
        scope.revalidate(bus).await
    }
    .await;
    if converted.as_ref().is_err_and(|error| !retryable(error)) {
        let cancel = scope.operation(&reply.key, "cancel")?;
        let _ = bus
            .request(
                "attachment.prepare.cancel",
                json!({"prepare_id":prepare_id,"generation":generation}),
                Some(&cancel),
            )
            .await;
    }
    converted?;
    Ok(Prepared {
        operation: scope.operation(&reply.key, "send")?,
        body: json!({"conversation_id":scope.conversation,"text":"",
            "prepares":[{"prepare_id":prepare_id}]}),
        prepare_id,
        generation,
        binding: Binding::new(scope),
    })
}

async fn fill_prepare(
    bus: &mut impl AgentBus,
    scope: &Scope<'_>,
    reply: &Reply,
    view: &Value,
    prepare_id: &str,
) -> Result<()> {
    let generation = view
        .get("generation")
        .and_then(Value::as_u64)
        .ok_or(Error::State)?;
    let max_chunk = view
        .get("max_chunk")
        .and_then(Value::as_u64)
        .ok_or(Error::State)?;
    let chunk_size =
        usize::try_from(max_chunk.min(CONVERSION_CHUNK as u64)).map_err(|_| Error::Limit)?;
    if chunk_size == 0 {
        return Err(Error::State);
    }
    let mut digest = ramflux_sdk::PlaintextDigester::new();
    let mut offset = 0_u64;
    for chunk in reply.bytes.chunks(chunk_size) {
        scope.revalidate(bus).await?;
        let operation = scope.operation(&reply.key, &format!("chunk:{offset}"))?;
        bus.request(
            "attachment.prepare.chunk",
            json!({
                "prepare_id":prepare_id,"generation":generation,"offset":offset,
                "data_base64":ramflux_protocol::encode_base64url(chunk),
            }),
            Some(&operation),
        )
        .await?;
        digest.update(chunk);
        offset = offset
            .checked_add(u64::try_from(chunk.len()).map_err(|_| Error::Limit)?)
            .ok_or(Error::Limit)?;
    }
    let digest = hex_digest(digest.finalize())?;
    let operation = scope.operation(&reply.key, "finish")?;
    scope.revalidate(bus).await?;
    bus.request(
        "attachment.prepare.finish",
        json!({
            "prepare_id":prepare_id,"generation":generation,"plaintext_length":offset,
            "plaintext_digest":digest,
        }),
        Some(&operation),
    )
    .await?;
    Ok(())
}

fn hex_digest(bytes: [u8; 32]) -> Result<String> {
    let mut text = String::with_capacity(64);
    for byte in bytes {
        write!(&mut text, "{byte:02x}").map_err(|_| Error::State)?;
    }
    Ok(text)
}

/// Incremental plaintext SHA-256 supplied by the bridge's cryptographic provider.
/// The implementation must hash the exact bytes without domain separation.
pub trait PlaintextSha256 {
    fn update(&mut self, bytes: &[u8]);
    #[must_use]
    fn finish(self) -> [u8; 32];
}

/// A key-free reference bound to the verified source message and its media index.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub object_id: String,
    pub mime: String,
    pub name: String,
    pub size: u64,
    pub index: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Description {
    pub source: Source,
    pub sha256: String,
    import: Import,
    binding: Binding,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    account: String,
    conversation: String,
    turn: String,
    message: String,
    revision: u64,
}

impl Binding {
    fn new(scope: &Scope<'_>) -> Self {
        Self {
            account: scope.identity.account_id.clone(),
            conversation: scope.conversation.into(),
            turn: scope.turn.into(),
            message: scope.message.into(),
            revision: scope.revision,
        }
    }

    fn check(&self, scope: &Scope<'_>) -> Result<()> {
        if self.account != scope.identity.account_id
            || self.conversation != scope.conversation
            || self.turn != scope.turn
            || self.message != scope.message
            || self.revision != scope.revision
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Import {
    id: String,
    generation: u64,
}

impl Description {
    #[must_use]
    pub fn wire(&self) -> Value {
        json!({"object_id":self.source.object_id,"mime":self.source.mime,
            "name":self.source.name,"size":self.source.size,"sha256":self.sha256})
    }
}

/// An admitted fetch request and its complete message policy.
pub struct FetchRequest<'a> {
    pub policy: Policy,
    pub descriptions: &'a [Description],
    pub params: &'a Value,
}

/// File conversion methods use the caller's authenticated account bus.
pub struct Service {
    account: String,
}

impl Service {
    pub(super) fn new(account: &str) -> Self {
        Self {
            account: account.into(),
        }
    }

    fn authorize(&self, scope: &Scope<'_>) -> Result<()> {
        if self.account != scope.identity.account_id {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    /// Publish only after the caller has persisted the exact prepared operation and body.
    /// # Errors
    /// Returns current authority or SDK failures; ambiguous sends retain the same operation id.
    pub async fn send_prepared(
        &self,
        bus: &mut impl AgentBus,
        scope: &Scope<'_>,
        prepared: &Prepared,
    ) -> Result<Value> {
        self.authorize(scope)?;
        prepared.binding.check(scope)?;
        if prepared.body.get("conversation_id").and_then(Value::as_str) != Some(scope.conversation)
        {
            return Err(Error::Unauthorized);
        }
        scope.revalidate(bus).await?;
        bus.request(
            "conversation.send",
            prepared.body.clone(),
            Some(&prepared.operation),
        )
        .await
    }

    /// Cancel an unpublished prepare after its turn loses permission or terminates.
    /// # Errors
    /// Returns SDK errors for the exact retained generation, without changing the operation.
    pub async fn cancel_prepared(
        &self,
        bus: &mut impl AgentBus,
        scope: &Scope<'_>,
        prepared: &Prepared,
    ) -> Result<()> {
        self.authorize(scope)?;
        prepared.binding.check(scope)?;
        let operation = scope.operation(&prepared.prepare_id, "attachment.prepare.cancel")?;
        bus.request(
            "attachment.prepare.cancel",
            json!({
                "prepare_id":prepared.prepare_id,"generation":prepared.generation,
            }),
            Some(&operation),
        )
        .await?;
        Ok(())
    }

    /// Decode one inline reply after complete plaintext admission checks.
    /// # Errors
    /// Rejects reserved fields, malformed base64, unsupported content or effective limits.
    pub async fn decode_reply(
        &self,
        bus: &mut impl AgentBus,
        scope: &Scope<'_>,
        params: &Value,
        policy: Policy,
    ) -> Result<Reply> {
        self.authorize(scope)?;
        if text(params, "conversation_id")? != scope.conversation
            || text(params, "turn_id")? != scope.turn
        {
            return Err(Error::Unauthorized);
        }
        scope.revalidate(bus).await?;
        Reply::decode(params, policy)
    }

    /// Stage a validated reply through SDK-managed durable prepares.
    /// # Errors
    /// Rejects stale scope, authority loss or an SDK conversion failure.
    pub async fn prepare_reply(
        &self,
        bus: &mut impl AgentBus,
        scope: &Scope<'_>,
        reply: &Reply,
        policy: Policy,
    ) -> Result<Prepared> {
        self.authorize(scope)?;
        prepare_reply(bus, scope, reply, policy).await
    }

    /// Preflight every source before importing any of the message's files.
    /// # Errors
    /// Rejects stale authority, invalid metadata, ambiguous object ids or effective limits.
    pub async fn sources(
        &self,
        bus: &mut impl AgentBus,
        scope: &Scope<'_>,
        policy: Policy,
    ) -> Result<Vec<Source>> {
        self.authorize(scope)?;
        let message = scope.read_current(bus).await?;
        let Some(media) = message.pointer("/content/message/media") else {
            return Ok(Vec::new());
        };
        let media = media.as_array().ok_or(Error::EngineRejected)?;
        if u64::try_from(media.len()).map_err(|_| Error::Limit)? > policy.files {
            return Err(Error::Limit);
        }
        let mut sources: Vec<Source> = Vec::new();
        for (index, item) in media.iter().enumerate() {
            let source = Source::from_media(item, index)?;
            if sources
                .iter()
                .any(|prior| prior.object_id == source.object_id)
            {
                return Err(Error::EngineRejected);
            }
            sources.push(source);
        }
        policy.check(sources.iter().map(|source| source.size))?;
        Ok(sources)
    }

    /// Compute complete plaintext descriptors before the input is admitted to PRX.
    /// # Errors
    /// Rejects any file failure without returning a partial descriptor list.
    pub async fn describe<H: PlaintextSha256>(
        &self,
        bus: &mut impl AgentBus,
        scope: &Scope<'_>,
        policy: Policy,
        mut hasher: impl FnMut() -> H,
    ) -> Result<Vec<Description>> {
        let sources = self.sources(bus, scope, policy).await?;
        let mut descriptions = Vec::new();
        for source in sources {
            match read_source(bus, scope, &source, hasher()).await {
                Ok((sha256, import)) => descriptions.push(Description {
                    source,
                    sha256,
                    import,
                    binding: Binding::new(scope),
                }),
                Err(error) => {
                    if !retryable(&error) {
                        let _ = self.release(bus, scope, &descriptions, true).await;
                    }
                    return Err(error);
                }
            }
        }
        if let Err(error) = scope.revalidate(bus).await {
            if !retryable(&error) {
                let _ = self.release(bus, scope, &descriptions, true).await;
            }
            return Err(error);
        }
        Ok(descriptions)
    }

    /// Serve only an object advertised for this exact conversation and turn.
    /// # Errors
    /// Rejects scope substitution, size/hash mismatch, a stale source or an over-limit fetch.
    pub async fn fetch<H: PlaintextSha256>(
        &self,
        bus: &mut impl AgentBus,
        scope: &Scope<'_>,
        fetch: FetchRequest<'_>,
        hasher: H,
    ) -> Result<Value> {
        const FIELDS: &[&str] = &["conversation_id", "turn_id", "object_id", "max_bytes"];
        self.authorize(scope)?;
        let FetchRequest {
            policy,
            descriptions,
            params: request,
        } = fetch;
        if request
            .as_object()
            .is_none_or(|fields| fields.keys().any(|field| !FIELDS.contains(&field.as_str())))
            || text(request, "conversation_id")? != scope.conversation
            || text(request, "turn_id")? != scope.turn
        {
            return Err(Error::Unauthorized);
        }
        policy.check(
            descriptions
                .iter()
                .map(|description| description.source.size),
        )?;
        let object = text(request, "object_id")?;
        let description = descriptions
            .iter()
            .find(|entry| entry.source.object_id == object)
            .ok_or(Error::Unauthorized)?;
        description.binding.check(scope)?;
        let maximum = request
            .get("max_bytes")
            .and_then(Value::as_u64)
            .ok_or(Error::EngineRejected)?;
        if description.source.size > maximum {
            return Err(Error::Limit);
        }
        wait_ready(
            bus,
            scope,
            &description.import.id,
            description.import.generation,
            description.source.size,
        )
        .await?;
        let (sha256, bytes) = read_ranges(
            bus,
            scope,
            ReadRange {
                size: description.source.size,
                import_id: &description.import.id,
                generation: description.import.generation,
                collect: true,
            },
            hasher,
        )
        .await?;
        if sha256 != description.sha256 {
            return Err(Error::EngineRejected);
        }
        scope.revalidate(bus).await?;
        Ok(json!({"bytes_b64":STANDARD.encode(bytes.as_slice()),"mime":description.source.mime}))
    }

    /// Release every retained import when its admitted turn is terminal.
    /// # Errors
    /// Attempts every cleanup, then reports the first SDK failure for reconciliation.
    pub async fn release(
        &self,
        bus: &mut impl AgentBus,
        scope: &Scope<'_>,
        descriptions: &[Description],
        cancelled: bool,
    ) -> Result<()> {
        self.authorize(scope)?;
        let method = if cancelled {
            "attachment.import.cancel"
        } else {
            "attachment.import.finish"
        };
        let mut failure = None;
        for description in descriptions {
            if let Err(error) = description.binding.check(scope) {
                if failure.is_none() {
                    failure = Some(error);
                }
                continue;
            }
            let operation = scope.operation(&description.import.id, method)?;
            if let Err(error) = bus
                .request(
                    method,
                    json!({"import_id":description.import.id}),
                    Some(&operation),
                )
                .await
                && failure.is_none()
            {
                failure = Some(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

impl Source {
    fn from_media(value: &Value, index: usize) -> Result<Self> {
        let size = match value.get("size") {
            Some(Value::String(number)) => number.parse().map_err(|_| Error::EngineRejected)?,
            Some(Value::Number(number)) => number.as_u64().ok_or(Error::EngineRejected)?,
            _ => return Err(Error::EngineRejected),
        };
        let object_id = text(value, "objectId")?;
        if object_id.len() > 1024 {
            return Err(Error::EngineRejected);
        }
        let mime = text(value, "mimeType")?;
        let name = match value.get("fileName") {
            None | Some(Value::Null) => "attachment",
            Some(Value::String(name)) => name.as_str(),
            _ => return Err(Error::EngineRejected),
        };
        validate_metadata(name, mime)?;
        Ok(Self {
            object_id: object_id.into(),
            mime: mime.into(),
            name: name.into(),
            size,
            index: u64::try_from(index).map_err(|_| Error::Limit)?,
        })
    }
}

async fn read_source<H: PlaintextSha256>(
    bus: &mut impl AgentBus,
    scope: &Scope<'_>,
    source: &Source,
    hasher: H,
) -> Result<(String, Import)> {
    scope.revalidate(bus).await?;
    let key = format!("{}:{}", source.index, source.object_id);
    let operation = scope.operation(&key, "import")?;
    let view = bus
        .request(
            "attachment.import.begin",
            json!({
                "message_id":scope.message,"index":source.index,"operation_id":operation,
            }),
            Some(&operation),
        )
        .await?;
    let import_id = text(&view, "import_id")?.to_owned();
    let result = async {
        if view.get("plaintext_length").and_then(Value::as_u64) != Some(source.size) {
            return Err(Error::EngineRejected);
        }
        let generation = view
            .get("generation")
            .and_then(Value::as_u64)
            .ok_or(Error::State)?;
        wait_ready(bus, scope, &import_id, generation, source.size).await?;
        let (sha256, _) = read_ranges(
            bus,
            scope,
            ReadRange {
                size: source.size,
                import_id: &import_id,
                generation,
                collect: false,
            },
            hasher,
        )
        .await?;
        Ok((sha256, generation))
    }
    .await;
    match result {
        Ok((sha256, generation)) => Ok((
            sha256,
            Import {
                id: import_id,
                generation,
            },
        )),
        Err(error) => {
            if !retryable(&error) {
                let operation = scope.operation(&import_id, "attachment.import.cancel")?;
                let _ = bus
                    .request(
                        "attachment.import.cancel",
                        json!({"import_id":import_id}),
                        Some(&operation),
                    )
                    .await;
            }
            Err(error)
        }
    }
}

fn retryable(error: &Error) -> bool {
    matches!(
        error,
        Error::Bus
            | Error::Resync
            | Error::AccountRestorePending
            | Error::Storage
            | Error::EngineUnavailable
            | Error::EngineTimeout
            | Error::RateLimited { .. }
    )
}

async fn wait_ready(
    bus: &mut impl AgentBus,
    scope: &Scope<'_>,
    import_id: &str,
    generation: u64,
    size: u64,
) -> Result<()> {
    loop {
        scope.revalidate(bus).await?;
        let view = bus
            .request(
                "attachment.import.status",
                json!({"import_id":import_id}),
                None,
            )
            .await?;
        if view.get("generation").and_then(Value::as_u64) != Some(generation)
            || view.get("plaintext_length").and_then(Value::as_u64) != Some(size)
        {
            return Err(Error::EngineRejected);
        }
        match text(&view, "state")? {
            "ready" => return Ok(()),
            "pending" | "range_ready" => {}
            _ => return Err(Error::EngineRejected),
        }
        let expires = view
            .get("expires_at")
            .and_then(Value::as_u64)
            .ok_or(Error::State)?;
        if crate::bus::now_ms() / 1000 >= expires {
            return Err(Error::EngineRejected);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

struct ReadRange<'a> {
    size: u64,
    import_id: &'a str,
    generation: u64,
    collect: bool,
}

async fn read_ranges<H: PlaintextSha256>(
    bus: &mut impl AgentBus,
    scope: &Scope<'_>,
    range: ReadRange<'_>,
    mut hasher: H,
) -> Result<(String, Zeroizing<Vec<u8>>)> {
    let ReadRange {
        size,
        import_id,
        generation,
        collect,
    } = range;
    let mut offset = 0_u64;
    let mut bytes = Zeroizing::new(Vec::new());
    while offset < size {
        scope.revalidate(bus).await?;
        let maximum = (size - offset).min(CONVERSION_CHUNK as u64);
        let view = bus.request("attachment.import.read", json!({
            "import_id":import_id,"generation":generation,"offset":offset,"max_bytes":maximum,
        }), None).await?;
        let encoded = view
            .get("bytes")
            .and_then(Value::as_str)
            .ok_or(Error::EngineRejected)?;
        if encoded.len() > CONVERSION_CHUNK.div_ceil(3) * 4 {
            return Err(Error::Limit);
        }
        let chunk = Zeroizing::new(
            ramflux_protocol::decode_base64url(encoded).map_err(|_| Error::EngineRejected)?,
        );
        if view.get("offset").and_then(Value::as_u64) != Some(offset)
            || u64::try_from(chunk.len()).map_err(|_| Error::Limit)? != maximum
        {
            return Err(Error::EngineRejected);
        }
        offset = offset.checked_add(maximum).ok_or(Error::Limit)?;
        if view.get("eof").and_then(Value::as_bool) != Some(offset == size) {
            return Err(Error::EngineRejected);
        }
        hasher.update(&chunk);
        if collect {
            bytes.try_reserve(chunk.len()).map_err(|_| Error::Limit)?;
            bytes.extend_from_slice(&chunk);
        }
    }
    scope.revalidate(bus).await?;
    Ok((hex_digest(hasher.finish())?, bytes))
}
