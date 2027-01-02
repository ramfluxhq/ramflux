// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! List-row facts that the directory already has locally: a bounded preview and an avatar kind.
//! Preview text is plain stored text. Attachment and system rows carry a kind and no text.

use crate::prelude::*;
use ramflux_protocol::PrincipalKind;
use ramflux_protocol::message as g;
use serde_json::{Map, Value, json};

/// Byte cap for one preview. Truncation keeps a char boundary and adds no ellipsis.
const PREVIEW_MAX_BYTES: usize = 256;

pub(super) fn attach_conversation(
    client: &RamfluxClient,
    conversation_id: &str,
    row: &mut Value,
) -> Result<(), SdkError> {
    row["peer_kind"] = json!(peer_kind(client, row)?);
    row[crate::VerifiedClassification::FIELD] = json!(peer_flag(client, row)?);
    row["voice_call_capable"] = json!(peer_voice_call_capable(client, row));
    row["preview"] = preview(client, conversation_id)?;
    Ok(())
}

fn peer_voice_call_capable(client: &RamfluxClient, row: &Value) -> bool {
    if is_group(row) || is_notepad(row) {
        return false;
    }
    let route_commitment = row
        .pointer("/direct_route/recipient_principal_commitment")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let peer = other_principal(row);
    let stored_commitment = match (route_commitment, peer.as_deref()) {
        (Some(commitment), _) => Some(commitment.to_owned()),
        (None, Some(principal)) => client
            .read_profile_facts(principal)
            .map(|facts| facts.profile.principal_commitment.clone())
            .or_else(|| {
                client
                    .account_db()
                    .ok()
                    .and_then(|db| db.client_record("identity", principal).ok().flatten())
                    .and_then(|saved| {
                        saved
                            .get("contact_identity_commitment")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                    })
            }),
        (None, None) => None,
    };
    let Some(principal_or_anchor) = peer.as_deref().or(stored_commitment.as_deref()) else {
        return false;
    };
    client.principal_voice_call_capable(principal_or_anchor, stored_commitment.as_deref())
}

fn peer_flag(client: &RamfluxClient, row: &Value) -> Result<Option<bool>, SdkError> {
    if is_group(row) || is_notepad(row) {
        return Ok(None);
    }
    let Some(peer) = other_principal(row) else {
        return Ok(None);
    };
    Ok(client.verified_classification(&peer)?.as_flag())
}
/// Avatar kind. Closed values are `person`, `group`, `agent`, and `notepad`.
/// The stored `kind` field stays `direct`, `group`, or `notepad`.
fn peer_kind(client: &RamfluxClient, row: &Value) -> Result<String, SdkError> {
    if is_notepad(row) {
        return Ok("notepad".to_owned());
    }
    if is_group(row) {
        return Ok("group".to_owned());
    }
    let Some(peer) = other_principal(row) else {
        return Ok("person".to_owned());
    };
    Ok(avatar_kind(client, &peer)?.to_owned())
}

fn is_notepad(row: &Value) -> bool {
    row.get("kind").and_then(Value::as_str) == Some("notepad")
        || row.get("is_notepad").and_then(Value::as_bool) == Some(true)
        || row
            .get("id")
            .and_then(Value::as_str)
            .is_some_and(ramflux_protocol::message::dm_scope::is_notepad_id)
}

fn is_group(row: &Value) -> bool {
    row.get("group_id").and_then(Value::as_str).is_some_and(|id| !id.is_empty())
        || row.get("kind").and_then(Value::as_str) == Some("group")
}

fn other_principal(row: &Value) -> Option<String> {
    if let Some(peer) = row.get("peer_principal_id").and_then(Value::as_str)
        && !peer.is_empty()
    {
        return Some(peer.to_owned());
    }
    let own = row.get("self_principal_id").and_then(Value::as_str);
    row.get("participants").and_then(Value::as_array).and_then(|participants| {
        participants
            .iter()
            .filter_map(Value::as_str)
            .find(|participant| Some(*participant) != own)
            .map(str::to_owned)
    })
}

fn avatar_kind(client: &RamfluxClient, principal: &str) -> Result<&'static str, SdkError> {
    if let Some(facts) = client.read_profile_facts(principal) {
        return Ok(kind_name(facts.profile.kind));
    }
    let stored = client.account_db()?.client_record("identity", principal)?;
    Ok(match stored.as_ref().and_then(|row| row.get("kind")).and_then(Value::as_str) {
        Some("headless_ai" | "bot" | "workflow" | "agent") => "agent",
        _ => "person",
    })
}

fn kind_name(kind: PrincipalKind) -> &'static str {
    match kind {
        PrincipalKind::Human => "person",
        PrincipalKind::HeadlessAi | PrincipalKind::Bot | PrincipalKind::Workflow => "agent",
    }
}

fn preview(client: &RamfluxClient, conversation: &str) -> Result<Value, SdkError> {
    let db = client.account_db()?;
    let Some((message_id, at)) = db.latest_visible_message(conversation)? else {
        return Ok(Value::Null);
    };
    if db
        .load_actor_state::<g::UnsupportedView>(&format!("routed/unsupported/{message_id}"))?
        .is_some()
    {
        return Ok(preview_value("unsupported", None, at));
    }
    let class = classify_body(client, &message_id)?;
    let mut value = preview_value(class.kind(), class.text(), at);
    if let PreviewClass::VoiceNote { duration_ms, duration_text, caption, .. } = &class {
        value["voice_note"] = json!(true);
        value["duration_ms"] = json!(duration_ms);
        value["duration_text"] = json!(duration_text);
        if let Some(caption) = caption {
            value["caption"] = json!(caption);
        }
    }
    if !matches!(class, PreviewClass::Unsupported) {
        value["author"] = serde_json::to_value(client.original_message_author(&message_id)?)?;
    }
    Ok(value)
}

fn classify_body(client: &RamfluxClient, message_id: &str) -> Result<PreviewClass, SdkError> {
    let db = client.account_db()?;
    let Some(bytes) = db.message_content_within(
        message_id,
        ramflux_protocol::message::validation::MAX_INNER_BYTES,
    )?
    else {
        return Ok(PreviewClass::Unsupported);
    };
    let Ok((_, mut content)) = RamfluxClient::decode_generated_inner(&bytes) else {
        return Ok(PreviewClass::Unsupported);
    };
    if let Some(g::content::Value::Edit(edit)) = content.value.as_ref() {
        match edit.replacement.clone() {
            Some(message) => content.value = Some(g::content::Value::Message(message)),
            None => return Ok(PreviewClass::System),
        }
    }
    g::private_revision::redact_content(&mut content);
    Ok(classify_content(&content))
}

fn classify_content(content: &g::Content) -> PreviewClass {
    match content.value.as_ref() {
        Some(g::content::Value::Message(message)) => classify_message(message),
        Some(
            g::content::Value::Service(_)
            | g::content::Value::Edit(_)
            | g::content::Value::Delete(_)
            | g::content::Value::Reaction(_)
            | g::content::Value::Receipt(_)
            | g::content::Value::Typing(_)
            | g::content::Value::Control(_)
            | g::content::Value::Surface(_)
            | g::content::Value::Task(_)
            | g::content::Value::Call(_)
            | g::content::Value::SelfSync(_),
        ) => PreviewClass::System,
        None => PreviewClass::Unsupported,
    }
}

fn classify_message(message: &g::Message) -> PreviewClass {
    if !message.media.is_empty() {
        if let Some(voice) = message.media.iter().find(|media| media.voice_note == Some(true)) {
            let duration_ms = voice.duration_ms.unwrap_or(0);
            let default_label = g::media_metadata::default_voice_note_preview_label(
                (duration_ms > 0).then_some(duration_ms),
            );
            let trimmed = message.text.trim();
            let (text, caption) = if trimmed.is_empty() {
                (default_label, None)
            } else {
                (bound_text(&format!("{default_label} · {trimmed}")), Some(bound_text(trimmed)))
            };
            return PreviewClass::VoiceNote {
                duration_ms,
                duration_text: g::media_metadata::format_voice_duration(duration_ms),
                text,
                caption,
            };
        }
        return PreviewClass::Attachment;
    }
    PreviewClass::Text(bound_text(&message.text))
}

enum PreviewClass {
    Text(String),
    VoiceNote { duration_ms: u64, duration_text: String, text: String, caption: Option<String> },
    Attachment,
    System,
    Unsupported,
}

impl PreviewClass {
    fn kind(&self) -> &'static str {
        match self {
            Self::Text(_) => "text",
            Self::VoiceNote { .. } => "voice_note",
            Self::Attachment => "attachment",
            Self::System => "system",
            Self::Unsupported => "unsupported",
        }
    }

    fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) | Self::VoiceNote { text, .. } => Some(text),
            Self::Attachment | Self::System | Self::Unsupported => None,
        }
    }
}

fn preview_value(kind: &str, text: Option<&str>, at: i64) -> Value {
    let mut value = Map::new();
    value.insert("kind".to_owned(), json!(kind));
    if let Some(text) = text {
        value.insert("text".to_owned(), json!(text));
    }
    value.insert("at".to_owned(), json!(at));
    value.insert("author".to_owned(), Value::Null);
    Value::Object(value)
}

fn bound_text(text: &str) -> String {
    if text.len() <= PREVIEW_MAX_BYTES {
        return text.to_owned();
    }
    let mut end = PREVIEW_MAX_BYTES;
    while !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or("").to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ramflux_crypto::custody::{
        GenesisInput, MasterKey, RecoveryPhrase, SelfSigningKey, create_genesis, verify_record,
    };
    use ramflux_protocol::{
        agent_profile::{AgentProfileV1, encode_agent_profile},
        custody::object_hash,
        domain, encode_base64url,
    };
    use zeroize::Zeroizing;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const TEST_NOW: u64 = 1_700_000_000;

    struct VoiceAgentAuthorityFixture {
        human: ramflux_crypto::custody::VerifiedRecord,
        agent: ramflux_crypto::custody::VerifiedRecord,
        agent_primary: SelfSigningKey,
        agent_anchor: String,
        agent_hash: String,
    }

    fn build_voice_agent_authority()
    -> Result<VoiceAgentAuthorityFixture, Box<dyn std::error::Error>> {
        let human_master = MasterKey::from_phrase(&RecoveryPhrase::from_entropy(&[31; 32])?)?;
        let human_primary = SelfSigningKey::from_vault_seed(&Zeroizing::new([32; 32]));
        let human_branch =
            ramflux_crypto::create_custody_device_branch("vector.example", "primary", 1, [33; 32]);
        let human_agree = ramflux_crypto::X25519KeyPair::from_seed([34; 32]);
        let human_env = create_genesis(
            &human_master,
            &human_primary,
            &human_branch,
            &human_agree,
            GenesisInput {
                principal_kind: PrincipalKind::Human,
                display_name: "Owner".into(),
                issued_at: TEST_NOW,
                master_cert_id: encode_base64url([35; 32]),
                branch_cert_id: encode_base64url([36; 32]),
                external_human_primary: None,
            },
        )?;
        let human = verify_record(&human_env, TEST_NOW, None, None)?;

        let agent_master = MasterKey::from_phrase(&RecoveryPhrase::from_entropy(&[41; 32])?)?;
        let agent_primary = SelfSigningKey::from_vault_seed(&Zeroizing::new([42; 32]));
        let agent_branch =
            ramflux_crypto::create_custody_device_branch("vector.example", "agent-1", 1, [43; 32]);
        let agent_agree = ramflux_crypto::X25519KeyPair::from_seed([44; 32]);
        let custodian_ref =
            human.envelope().body.master_certificate.body.primary_device_ref.clone();
        let agent_env = create_genesis(
            &agent_master,
            &agent_primary,
            &agent_branch,
            &agent_agree,
            GenesisInput {
                principal_kind: PrincipalKind::HeadlessAi,
                display_name: "Voice Agent".into(),
                issued_at: TEST_NOW,
                master_cert_id: encode_base64url([45; 32]),
                branch_cert_id: encode_base64url([46; 32]),
                external_human_primary: Some(custodian_ref),
            },
        )?;
        let agent = verify_record(&agent_env, TEST_NOW, None, Some(&human))?;
        let agent_anchor = agent.envelope().body.account_anchor.clone();
        let agent_hash = object_hash(agent.envelope())?;
        Ok(VoiceAgentAuthorityFixture { human, agent, agent_primary, agent_anchor, agent_hash })
    }

    #[test]
    fn attach_conversation_and_principal_lookup_project_voice_call_capable_from_agent_profile_and_identity_record()
    -> TestResult {
        let VoiceAgentAuthorityFixture { human, agent, agent_primary, agent_anchor, agent_hash } =
            build_voice_agent_authority()?;
        let custodian_ref =
            human.envelope().body.master_certificate.body.primary_device_ref.clone();

        let mk_profile =
            |epoch: u64, capable: bool| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
                let body = AgentProfileV1 {
                    schema: domain::AGENT_PROFILE.into(),
                    version: 1,
                    agent_anchor: agent_anchor.clone(),
                    agent_custody_hash: agent_hash.clone(),
                    custodian_anchor: human.envelope().body.account_anchor.clone(),
                    custodian_primary: custodian_ref.clone(),
                    kind: "headless_ai".into(),
                    profile_epoch: epoch,
                    responsibility: "Voice assistant".into(),
                    provider: "local".into(),
                    model: "prx".into(),
                    persona_version: 1,
                    persona_hash: encode_base64url([47; 32]),
                    voice_call_capable: Some(capable),
                };
                Ok(encode_agent_profile(
                    &agent_primary.sign_agent_profile(body, &agent, &human, TEST_NOW)?,
                )?)
            };

        let dir = tempfile::tempdir()?;
        let index = ramflux_storage::AccountIndex::open(dir.path())?;
        index.create_account("secondary", &human.envelope().body.account_anchor)?;
        let key = ramflux_storage::AccountDbKey::derive("secondary", b"secondary-secret");
        let db = ramflux_storage::AccountDb::open(&index, "secondary", &key)?;
        let agent_principal = "p_voice_agent_1";
        db.persist_client_record(
            "identity",
            agent_principal,
            &json!({
                "principal_id": agent_principal,
                "contact_identity_commitment": agent_anchor,
                "kind": "headless_ai",
                "display_name": "Voice Agent"
            }),
        )?;
        db.persist_client_record(
            "identity",
            "p_human_peer",
            &json!({
                "principal_id": "p_human_peer",
                "contact_identity_commitment": human.envelope().body.account_anchor,
                "kind": "human",
                "display_name": "Owner"
            }),
        )?;

        let mut client = RamfluxClient::new();
        client.active_account_db = Some(db);
        client.observe_verified_agent_profile(&mk_profile(1, true)?, &agent, &human, TEST_NOW)?;

        assert!(
            client.principal_voice_call_capable(agent_principal, None),
            "principal_voice_call_capable must resolve contact_identity_commitment from AccountDb identity record"
        );

        let mut dm_row = json!({
            "id": "dm-agent-1",
            "kind": "direct",
            "peer_principal_id": agent_principal,
        });
        attach_conversation(&client, "dm-agent-1", &mut dm_row)?;
        assert_eq!(dm_row["peer_kind"], json!("agent"));
        assert_eq!(dm_row["voice_call_capable"], json!(true));

        let mut human_row = json!({
            "id": "dm-human-1",
            "kind": "direct",
            "peer_principal_id": "p_human_peer",
        });
        attach_conversation(&client, "dm-human-1", &mut human_row)?;
        assert_eq!(human_row["voice_call_capable"], json!(false));

        let mut group_row = json!({
            "id": "grp-1",
            "kind": "group",
            "group_id": "grp-1",
            "peer_principal_id": agent_principal,
        });
        attach_conversation(&client, "grp-1", &mut group_row)?;
        assert_eq!(group_row["voice_call_capable"], json!(false));

        client.observe_verified_agent_profile(&mk_profile(2, false)?, &agent, &human, TEST_NOW)?;
        let mut dm_row_disabled = json!({
            "id": "dm-agent-1",
            "kind": "direct",
            "peer_principal_id": agent_principal,
        });
        attach_conversation(&client, "dm-agent-1", &mut dm_row_disabled)?;
        assert_eq!(dm_row_disabled["voice_call_capable"], json!(false));
        Ok(())
    }
}
