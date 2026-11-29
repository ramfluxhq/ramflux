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
// Explicit P-4 bridge limits; the SDK may impose a smaller plaintext bound.
const BRIDGE_FILE_BYTES: u64 = 50 * 1024 * 1024;
const BRIDGE_FRAME_BYTES: usize = 72 * 1024 * 1024;

/// Effective plaintext limits supplied by the authoritative RF/PRX policy.
#[derive(Clone, Copy, Deserialize, Serialize)]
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
            "attachment_id",
            "size",
            "sha256",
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
        let attachment = text(params, "attachment_id")?;
        if attachment.len() > 256 || attachment.chars().any(char::is_control) {
            return Err(Error::EngineRejected);
        }
        let declared = params
            .get("size")
            .and_then(Value::as_u64)
            .ok_or(Error::EngineRejected)?;
        policy.check([declared])?;
        let expected = text(params, "sha256")?;
        if expected.len() != 64
            || !expected
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(Error::EngineRejected);
        }
        let mime = text(params, "mime")?;
        let name = text(params, "name")?;
        validate_metadata(name, mime)?;
        let encoded = params
            .get("bytes_b64")
            .and_then(Value::as_str)
            .ok_or(Error::EngineRejected)?;
        let length = decoded_length(encoded)?;
        let length_u64 = u64::try_from(length).map_err(|_| Error::Limit)?;
        policy.check([length_u64])?;
        if length_u64 != declared {
            return Err(Error::EngineRejected);
        }
        let bytes = Zeroizing::new(
            STANDARD
                .decode(encoded)
                .map_err(|_| Error::EngineRejected)?,
        );
        if bytes.len() != length {
            return Err(Error::EngineRejected);
        }
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        if hex_digest(hasher.finish())? != expected {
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

fn decoded_length(encoded: &str) -> Result<usize> {
    // Standard padded base64 has no whitespace and at most two trailing '=' bytes.
    if !encoded.len().is_multiple_of(4) {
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
    encoded
        .len()
        .checked_div(4)
        .and_then(|n| n.checked_mul(3))
        .and_then(|n| n.checked_sub(padding))
        .ok_or(Error::Limit)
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
#[derive(Clone, Deserialize, Serialize)]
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
    let recipient = participant::conversation(bus, scope.identity, scope.conversation)
        .await?.ok_or(Error::Unauthorized)?;
    let mut body = json!({"operation_id":operation,"file_name":reply.name,"mime":reply.mime});
    let fields = body.as_object_mut().ok_or(Error::State)?;
    if let Some(group) = recipient.get("group_id").and_then(Value::as_str) {
        fields.insert("kind".into(), json!("group"));
        fields.insert("group_id".into(), json!(group));
    } else {
        fields.insert("kind".into(), json!("dm"));
        fields.insert("peer".into(), json!(scope.conversation));
    }
    let result = bus
        .request(
            "attachment.prepare.begin",
            body,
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

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Description {
    pub source: Source,
    pub sha256: String,
    import: Import,
    binding: Binding,
}

#[derive(Clone, Deserialize, Serialize)]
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

#[derive(Clone, Deserialize, Serialize)]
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
    pub(in crate::bridge) fn new(account: &str) -> Self {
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
        let result = bus
            .request(
                "conversation.send",
                prepared.body.clone(),
                Some(&prepared.operation),
            )
            .await?;
        if result.get("delivery_state").and_then(Value::as_str) != Some("submitted") {
            return Err(Error::EngineRejected);
        }
        Ok(result)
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
                mime: &description.source.mime,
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
                mime: &source.mime,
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

pub(in crate::bridge) fn retryable(error: &Error) -> bool {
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
    mime: &'a str,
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
        mime,
        collect,
    } = range;
    let mut content = ContentCheck::new(mime);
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
        content.chunk(&chunk)?;
        hasher.update(&chunk);
        if collect {
            bytes.try_reserve(chunk.len()).map_err(|_| Error::Limit)?;
            bytes.extend_from_slice(&chunk);
        }
    }
    scope.revalidate(bus).await?;
    content.finish()?;
    Ok((hex_digest(hasher.finish())?, bytes))
}

/// A checkpointed source and the exact SDK prepares accepted from its output stream.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::bridge) struct TurnFiles {
    identity: Checkpoint,
    conversation: String,
    message: String,
    revision: u64,
    pub(in crate::bridge) policy: Policy,
    descriptions: Vec<Description>,
    replies: std::collections::BTreeMap<String, FileReply>,
    released: bool,
    pub(in crate::bridge) aborted: bool,
    failed: bool,
    notices: std::collections::BTreeSet<String>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FileReply {
    index: usize,
    fingerprint: String,
    prepared: Option<Prepared>,
    settled: bool,
    rejected: bool,
}

impl TurnFiles {
    fn scope<'a>(&'a self, turn: &'a str) -> Scope<'a> {
        Scope {
            identity: &self.identity,
            conversation: &self.conversation,
            turn,
            message: &self.message,
            revision: self.revision,
        }
    }

    pub(in crate::bridge) fn pending(&self) -> bool {
        self.next_index().is_some()
    }
    pub(in crate::bridge) fn next_index(&self) -> Option<usize> {
        self.replies
            .values()
            .filter(|reply| !reply.settled)
            .map(|reply| reply.index)
            .min()
    }

    pub(in crate::bridge) fn abort(&mut self) {
        self.aborted = true;
        self.failed = true;
    }
    pub(in crate::bridge) fn reply_hash(&self, key: &str) -> Option<&str> {
        self.replies
            .get(key)
            .map(|reply| reply.fingerprint.as_str())
    }
    pub(in crate::bridge) fn retained(&self) -> bool {
        !self.released
    }

    pub(in crate::bridge) fn wire(&self) -> Vec<Value> {
        self.descriptions.iter().map(Description::wire).collect()
    }
}

struct Sha256(sha2::Sha256);
impl Sha256 {
    fn new() -> Self {
        use sha2::Digest as _;
        Self(sha2::Sha256::new())
    }
}
impl PlaintextSha256 for Sha256 {
    fn update(&mut self, bytes: &[u8]) {
        use sha2::Digest as _;
        self.0.update(bytes);
    }
    fn finish(self) -> [u8; 32] {
        use sha2::Digest as _;
        self.0.finalize().into()
    }
}

async fn sdk_policy(bus: &mut impl AgentBus, conversation: &str) -> Result<Policy> {
    let limits = bus
        .request(
            "attachment.limits",
            json!({"conversation_id":conversation}),
            None,
        )
        .await?;
    let file_bytes = limits
        .get("max_file_bytes")
        .and_then(Value::as_u64)
        .ok_or(Error::State)?;
    // Apply the SDK byte budget to the complete RF message before any transfer.
    // Each reply.attachment is one RF message; PRX has no implicit policy limits.
    let message_bytes = file_bytes;
    let files = limits
        .get("max_files")
        .and_then(Value::as_u64)
        .ok_or(Error::State)?;
    Ok(Policy {
        file_bytes: file_bytes.min(BRIDGE_FILE_BYTES),
        message_bytes,
        files,
    })
}

pub(in crate::bridge) async fn admit(
    bus: &mut impl AgentBus,
    identity: &Checkpoint,
    input: &crate::ConversationInput<'_>,
    turn: &str,
    queue: &Queue,
) -> Result<TurnFiles> {
    let message = crate::message_input::read(bus, input.conversation_id, input.message_id)
        .await?
        .ok_or(Error::Unauthorized)?;
    let revision = message
        .get("revision")
        .and_then(Value::as_u64)
        .ok_or(Error::State)?;
    let policy = sdk_policy(bus, input.conversation_id).await?;
    queue.set_policy(policy)?;
    let identity = Checkpoint {
        account_id: identity.account_id.clone(),
        principal_id: identity.principal_id.clone(),
        device_id: identity.device_id.clone(),
        native_account: identity.native_account,
        ..Checkpoint::default()
    };
    let scope = Scope {
        identity: &identity,
        conversation: input.conversation_id,
        turn,
        message: input.message_id,
        revision,
    };
    let descriptions = Service::new(&identity.account_id)
        .describe(bus, &scope, policy, Sha256::new)
        .await?;
    Ok(TurnFiles {
        identity,
        conversation: input.conversation_id.into(),
        message: input.message_id.into(),
        revision,
        policy,
        descriptions,
        replies: std::collections::BTreeMap::new(),
        released: false,
        aborted: false,
        failed: false,
        notices: std::collections::BTreeSet::new(),
    })
}

pub(in crate::bridge) struct Completion {
    pub id: super::super::wire::Id,
    pub result: Result<Value>,
}
struct Work {
    id: super::super::wire::Id,
    method: String,
    params: Value,
    response: tokio::sync::mpsc::Sender<Completion>,
}

/// One active conversion and one waiting frame; the socket never awaits SDK work.
pub(in crate::bridge) struct Queue {
    work: std::sync::Mutex<std::collections::VecDeque<Work>>,
    active: std::sync::Mutex<Option<String>>,
    frame: std::sync::atomic::AtomicUsize,
}
impl Default for Queue {
    fn default() -> Self {
        Self {
            work: std::sync::Mutex::new(std::collections::VecDeque::new()),
            active: std::sync::Mutex::new(None),
            frame: std::sync::atomic::AtomicUsize::new(BRIDGE_FRAME_BYTES),
        }
    }
}
impl Queue {
    pub(in crate::bridge) fn set_policy(&self, policy: Policy) -> Result<()> {
        if policy.file_bytes > BRIDGE_FILE_BYTES {
            return Err(Error::Limit);
        }
        self.frame
            .store(BRIDGE_FRAME_BYTES, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
    pub(in crate::bridge) fn frame_limit(&self) -> usize {
        self.frame.load(std::sync::atomic::Ordering::Relaxed)
    }
    pub(in crate::bridge) fn busy(&self, turn: &str) -> Result<bool> {
        Ok(
            self.active.lock().map_err(|_| Error::Storage)?.as_deref() == Some(turn)
                || self
                    .work
                    .lock()
                    .map_err(|_| Error::Storage)?
                    .iter()
                    .any(|work| work.params.get("turn_id").and_then(Value::as_str) == Some(turn)),
        )
    }
    pub(in crate::bridge) fn enqueue(
        &self,
        id: super::super::wire::Id,
        method: &str,
        params: Value,
        response: tokio::sync::mpsc::Sender<Completion>,
    ) -> Result<()> {
        let mut work = self.work.lock().map_err(|_| Error::Storage)?;
        if !work.is_empty() {
            return Err(Error::Limit);
        }
        work.push_back(Work {
            id,
            method: method.into(),
            params,
            response,
        });
        Ok(())
    }
}

/// Service queued frames and durable sends using the host's authenticated bus.
pub(in crate::bridge) async fn drive(
    bus: &mut impl AgentBus,
    journal: &super::super::outbox::Journal,
) -> Result<()> {
    let work = journal
        .files
        .work
        .lock()
        .map_err(|_| Error::Storage)?
        .pop_front();
    if let Some(work) = work {
        let turn = text(&work.params, "turn_id").map(str::to_owned);
        *journal.files.active.lock().map_err(|_| Error::Storage)? = turn.ok();
        let result = match process(bus, journal, &work.method, &work.params).await {
            Err(error)
                if work.method == "reply.attachment"
                    && !retryable(&error)
                    && !error.stops_host() =>
            {
                refuse_output(journal, &work.params, failure(&error))?;
                Err(error)
            }
            Err(error)
                if work.method == "attachment.fetch"
                    && !retryable(&error)
                    && !error.stops_host() =>
            {
                refuse_fetch(journal, &work.params, failure(&error))?;
                Err(error)
            }
            other => other,
        };
        *journal.files.active.lock().map_err(|_| Error::Storage)? = None;
        let fatal = match result.as_ref().err() {
            Some(Error::IdentityLost) => Some(Error::IdentityLost),
            Some(Error::Storage) => Some(Error::Storage),
            Some(Error::BridgeRefused { code }) => Some(Error::BridgeRefused { code: *code }),
            _ => None,
        };
        // A lost reader leaves the prepared operation in the journal; PRX replay obtains
        // its existing receipt rather than preparing/sending a second RF message.
        let _ = work
            .response
            .send(Completion {
                id: work.id,
                result,
            })
            .await;
        if let Some(error) = fatal {
            return Err(error);
        }
    }
    settle(bus, journal).await?;
    release_terminal(bus, journal).await
}

async fn process(
    bus: &mut impl AgentBus,
    journal: &super::super::outbox::Journal,
    method: &str,
    params: &Value,
) -> Result<Value> {
    let turn = text(params, "turn_id")?;
    let state = journal.snapshot()?;
    let files = state.files.get(turn).ok_or(Error::Unauthorized)?;
    if text(params, "conversation_id")? != files.conversation {
        return Err(Error::Unauthorized);
    }
    if method == "reply.attachment" {
        return receive_reply(bus, journal, turn, files, params).await;
    }
    if files.aborted || files.released || !state.turns.contains_key(turn) {
        return Err(Error::Unauthorized);
    }
    let scope = files.scope(turn);
    let service = Service::new(&files.identity.account_id);
    let policy = sdk_policy(bus, &files.conversation).await?;
    service
        .fetch(
            bus,
            &scope,
            FetchRequest {
                policy,
                descriptions: &files.descriptions,
                params,
            },
            Sha256::new(),
        )
        .await
}

async fn receive_reply(
    bus: &mut impl AgentBus,
    journal: &super::super::outbox::Journal,
    turn: &str,
    files: &TurnFiles,
    params: &Value,
) -> Result<Value> {
    let key = text(params, "idempotency_key")?;
    // Fingerprint the original full request before any SDK side effect. This deliberately
    // shares the bridge's existing exact JSON fingerprint semantics with other replies.
    let fingerprint = super::super::wire::digest(params)?;
    if let Some(old) = files.replies.get(key) {
        if old.fingerprint != fingerprint {
            return Err(Error::EngineRejected);
        }
        if old.settled || old.prepared.is_some() {
            return if !old.rejected && old.prepared.is_some() {
                Ok(json!({}))
            } else {
                Err(Error::EngineRejected)
            };
        }
    }
    if files.aborted || !journal.snapshot()?.turns.contains_key(turn) {
        return Err(Error::Unauthorized);
    }
    let policy = sdk_policy(bus, &files.conversation).await?;
    journal.files.set_policy(policy)?;
    let scope = files.scope(turn);
    let service = Service::new(&files.identity.account_id);
    let prepared = async {
        let reply = service.decode_reply(bus, &scope, params, policy).await?;
        service.prepare_reply(bus, &scope, &reply, policy).await
    }
    .await;
    let prepared = match prepared {
        Ok(prepared) => prepared,
        Err(error) if retryable(&error) => return Err(error),
        Err(error) => {
            refuse_output(journal, params, failure(&error))?;
            return Err(error);
        }
    };
    let commit = journal.update(|state| {
        state
            .turns
            .get_mut(turn)
            .ok_or(Error::Unauthorized)?
            .saw_final = true;
        let files = state.files.get_mut(turn).ok_or(Error::State)?;
        if files.aborted {
            return Err(Error::Unauthorized);
        }
        let reply = files.replies.get_mut(key).ok_or(Error::State)?;
        reply.prepared = Some(prepared.clone());
        Ok(())
    });
    if let Err(error) = commit {
        if !retryable(&error) {
            let _ = service.cancel_prepared(bus, &scope, &prepared).await;
        }
        return Err(error);
    }
    Ok(json!({}))
}

fn reject(
    journal: &super::super::outbox::Journal,
    id: &str,
    reason: Option<crate::EngineFailure>,
) -> Result<()> {
    journal.update(|state| {
        let files = state.files.get_mut(id).ok_or(Error::State)?;
        if !files.failed {
            files.failed = true;
            files.aborted = true;
            if let Some(turn) = state.turns.get_mut(id) {
                turn.reject_attachment(reason)?;
            }
        }
        Ok(())
    })
}

async fn settle(bus: &mut impl AgentBus, journal: &super::super::outbox::Journal) -> Result<()> {
    let snapshot = journal.snapshot()?;
    for (id, files) in &snapshot.files {
        let scope = files.scope(id);
        let service = Service::new(&files.identity.account_id);
        let mut replies: Vec<_> = files
            .replies
            .iter()
            .filter(|(_, reply)| !reply.settled)
            .collect();
        replies.sort_by_key(|(_, reply)| reply.index);
        for (key, reply) in replies {
            let current = journal.snapshot()?;
            let earlier_text = current
                .turns
                .get(id)
                .and_then(|turn| turn.outputs.front())
                .is_some_and(|output| output.index < reply.index);
            if earlier_text {
                break;
            }
            let Some(prepared) = reply.prepared.as_ref() else {
                if files.aborted || !current.turns.contains_key(id) {
                    journal.update(|state| {
                        state
                            .files
                            .get_mut(id)
                            .and_then(|files| files.replies.get_mut(key))
                            .ok_or(Error::State)?
                            .settled = true;
                        Ok(())
                    })?;
                    continue;
                }
                break;
            };
            let active = current.turns.contains_key(id)
                && current.files.get(id).is_some_and(|files| !files.aborted);
            let result = if active {
                service.send_prepared(bus, &scope, prepared).await
            } else {
                Err(Error::Unauthorized)
            };
            if let Err(error) = result {
                if retryable(&error) {
                    return Err(error);
                }
                let _ = service.cancel_prepared(bus, &scope, prepared).await;
                let params = json!({"turn_id":id,"conversation_id":files.conversation,"idempotency_key":key});
                refuse_output(journal, &params, failure(&error))?;
            }
            journal.update(|state| {
                let reply = state
                    .files
                    .get_mut(id)
                    .and_then(|files| files.replies.get_mut(key))
                    .ok_or(Error::State)?;
                reply.settled = true;
                Ok(())
            })?;
        }
    }
    Ok(())
}

async fn release_terminal(
    bus: &mut impl AgentBus,
    journal: &super::super::outbox::Journal,
) -> Result<()> {
    let state = journal.snapshot()?;
    for (id, files) in &state.files {
        let terminal = state.turns.get(id).is_none_or(|turn| turn.terminal);
        if !terminal || files.released || files.pending() || journal.files.busy(id)? {
            continue;
        }
        let service = Service::new(&files.identity.account_id);
        service
            .release(bus, &files.scope(id), &files.descriptions, files.aborted)
            .await?;
        journal.update(|state| {
            let files = state.files.get_mut(id).ok_or(Error::State)?;
            files.released = true;
            files.descriptions.clear();
            Ok(())
        })?;
    }
    Ok(())
}

pub(in crate::bridge) fn events(
    journal: Result<&std::sync::Arc<super::super::outbox::Journal>>,
) -> Result<Vec<crate::EngineEvent>> {
    let journal = journal?;
    let mut state = journal.snapshot()?;
    for id in state.turns.keys().cloned().collect::<Vec<_>>() {
        if journal.files.busy(&id)? {
            state.turns.remove(&id);
        }
    }
    Ok(state.events())
}

pub(in crate::bridge) fn dispatch(
    journal: &super::super::outbox::Journal,
    frame: &mut super::super::wire::Frame,
    response: &tokio::sync::mpsc::Sender<Completion>,
) -> Result<bool> {
    let Some(method @ ("attachment.fetch" | "reply.attachment")) = frame.method.as_deref() else {
        return Ok(false);
    };
    let params = frame.params.take().ok_or(Error::EngineRejected)?;
    let scope =
        json!({"conversation_id":params.get("conversation_id"),"turn_id":params.get("turn_id"),"idempotency_key":params.get("idempotency_key")});
    if method == "reply.attachment" {
        match reserve(journal, &params) {
            Ok(false) => {
                response
                    .try_send(Completion {
                        id: frame.id.clone(),
                        result: Ok(json!({})),
                    })
                    .map_err(|_| Error::EngineUnavailable)?;
                return Ok(true);
            }
            Ok(true) => {}
            Err(error) => {
                if matches!(error, Error::Storage) {
                    return Err(error);
                }
                if !retryable(&error) && !error.stops_host() {
                    notice_output(journal, &scope, failure(&error))?;
                }
                response
                    .try_send(Completion {
                        id: frame.id.clone(),
                        result: Err(error),
                    })
                    .map_err(|_| Error::EngineUnavailable)?;
                return Ok(true);
            }
        }
    }
    if let Err(error) = journal
        .files
        .enqueue(frame.id.clone(), method, params, response.clone())
    {
        let result = if method == "reply.attachment" {
            refuse_output(journal, &scope, Some(crate::EngineFailure::Busy))?;
            Err(error)
        } else {
            refuse_fetch(journal, &scope, Some(crate::EngineFailure::Busy))?;
            Err(error)
        };
        response
            .try_send(Completion {
                id: frame.id.clone(),
                result,
            })
            .map_err(|_| Error::EngineUnavailable)?;
    }
    Ok(true)
}

// Reserve one shared output ordinal before later text frames can enter the journal.
fn reserve(journal: &super::super::outbox::Journal, params: &Value) -> Result<bool> {
    let id = text(params, "turn_id")?;
    let key = text(params, "idempotency_key")?;
    if key.len() > 256 {
        return Err(Error::EngineRejected);
    }
    let fingerprint = super::super::wire::digest(params)?;
    journal.update(|state| {
        state.check_file_key(id, key, &fingerprint)?;
        let files = state.files.get_mut(id).ok_or(Error::Unauthorized)?;
        if text(params, "conversation_id")? != files.conversation {
            return Err(Error::Unauthorized);
        }
        if let Some(reply) = files.replies.get(key) {
            if reply.fingerprint != fingerprint {
                return Err(Error::EngineRejected);
            }
            if reply.rejected {
                return Err(Error::EngineRejected);
            }
            if !reply.settled && reply.prepared.is_none() && journal.files.busy(id)? {
                return Err(Error::EngineUnavailable);
            }
            return Ok(!reply.settled && reply.prepared.is_none());
        }
        let turn = state.turns.get_mut(id).ok_or(Error::Unauthorized)?;
        if files.aborted || turn.terminal {
            return Err(Error::Unauthorized);
        }
        let index = turn.next_output;
        turn.next_output = index.checked_add(1).ok_or(Error::Limit)?;
        files.replies.insert(
            key.into(),
            FileReply {
                index,
                fingerprint,
                prepared: None,
                settled: false,
                rejected: false,
            },
        );
        Ok(true)
    })
}

struct ContentCheck<'a> {
    mime: &'a str,
    first: bool,
    tail: Zeroizing<Vec<u8>>,
}
impl<'a> ContentCheck<'a> {
    fn new(mime: &'a str) -> Self {
        Self {
            mime,
            first: true,
            tail: Zeroizing::new(Vec::new()),
        }
    }
    fn chunk(&mut self, bytes: &[u8]) -> Result<()> {
        if self.first && self.mime != "text/plain" {
            validate_content(self.mime, bytes)?;
        }
        self.first = false;
        if self.mime == "text/plain" {
            self.tail
                .try_reserve(bytes.len())
                .map_err(|_| Error::Limit)?;
            self.tail.extend_from_slice(bytes);
            let consumed = match std::str::from_utf8(&self.tail) {
                Ok(_) => self.tail.len(),
                Err(error) if error.error_len().is_none() => error.valid_up_to(),
                Err(_) => return Err(Error::EngineRejected),
            };
            let remaining = Zeroizing::new(self.tail.get(consumed..).ok_or(Error::State)?.to_vec());
            self.tail.clear();
            self.tail.extend_from_slice(&remaining);
        }
        Ok(())
    }
    fn finish(&self) -> Result<()> {
        if self.first {
            validate_content(self.mime, &[])?;
        }
        if !self.tail.is_empty() {
            return Err(Error::EngineRejected);
        }
        Ok(())
    }
}

fn refuse_fetch(
    journal: &super::super::outbox::Journal,
    params: &Value,
    reason: Option<crate::EngineFailure>,
) -> Result<()> {
    let (Ok(id), Ok(conversation)) = (text(params, "turn_id"), text(params, "conversation_id"))
    else {
        return Ok(());
    };
    if journal
        .snapshot()?
        .files
        .get(id)
        .is_some_and(|files| files.conversation == conversation)
    {
        reject(journal, id, reason)?;
    }
    Ok(())
}

pub(in crate::bridge) fn failure(error: &Error) -> Option<crate::EngineFailure> {
    match error {
        Error::Unauthorized | Error::IdentityLost => None,
        Error::Limit => Some(crate::EngineFailure::AttachmentTooLarge),
        _ => Some(crate::EngineFailure::AttachmentInvalid),
    }
}


// A rejected output is one RF message, not a failure of the other registered files.
fn refuse_output(journal: &super::super::outbox::Journal, params: &Value, reason: Option<crate::EngineFailure>) -> Result<()> {
    let (Ok(id), Ok(conversation)) = (text(params, "turn_id"), text(params, "conversation_id")) else { return Ok(()); };
    let known = journal.update(|state| {
        let Some(files) = state.files.get_mut(id).filter(|files| files.conversation == conversation) else { return Ok(true); };
        let key = text(params, "idempotency_key").ok();
        let Some(reply) = key.and_then(|key| files.replies.get_mut(key)) else { return Ok(false); };
        if reply.rejected || reply.settled { return Ok(true); }
        reply.rejected = true;
        reply.settled = true;
        if let (Some(turn), Some(reason)) = (state.turns.get_mut(id), reason.clone()) {
            turn.attachment_refusal(reply.index, reason);
        }
        Ok(true)
    })?;
    if !known { notice_output(journal, params, reason)?; }
    Ok(())
}

fn notice_output(journal: &super::super::outbox::Journal, params: &Value, reason: Option<crate::EngineFailure>) -> Result<()> {
    let (Ok(id), Ok(conversation), Some(reason)) = (text(params, "turn_id"), text(params, "conversation_id"), reason) else { return Ok(()); };
    let notice = super::super::wire::digest(params)?;
    journal.update(|state| {
        let Some(files) = state.files.get_mut(id).filter(|files| files.conversation == conversation) else { return Ok(()); };
        if text(params, "idempotency_key").ok().and_then(|key| files.replies.get(key)).is_some_and(|reply| reply.rejected)
            || !files.notices.insert(notice) { return Ok(()); }
        if let Some(turn) = state.turns.get_mut(id) { turn.attachment_notice(reason)?; }
        Ok(())
    })
}

pub(in crate::bridge) fn refuse_oversized(journal: &super::super::outbox::Journal, frame: &super::super::wire_drain::Envelope) -> Result<()> {
    let scope = json!({"conversation_id":frame.params.conversation_id,"turn_id":frame.params.turn_id});
    if frame.method != "reply.attachment" { return journal.refuse_reply(&scope); }
    let mut hash = Sha256::new();
    match &frame.id {
        super::super::wire::Id::String(id) => hash.update(id.as_bytes()),
        super::super::wire::Id::Number(id) => hash.update(&id.to_le_bytes()),
        super::super::wire::Id::Null => return Err(Error::EngineRejected),
    }
    let params = json!({"conversation_id":frame.params.conversation_id,"turn_id":frame.params.turn_id,
        "idempotency_key":format!("oversize:{}",hex_digest(hash.finish())?)});
    notice_output(journal, &params, Some(crate::EngineFailure::AttachmentTooLarge))
}
