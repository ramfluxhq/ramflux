// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Full canonical `Inner` decode and renderability classification shared by storage unread/preview
//! predicates and SDK read models.

use prost::Message as _;

use super::{
    Call, Content, EventIdentity, Inner, Message, call, content, identity, registry,
    validation::{self, ScanOutcome},
};
use crate::large_attachment;

/// Classification of stored `runtime_message_content` bytes under full canonical `Inner` decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RenderableInnerClass {
    /// Supported, canonical `Message` (or `Edit` with a `replacement` `Message`) carrying valid
    /// media attachments/voice note or non-empty trimmed text. Eligible for both unread badges and
    /// primary conversation previews.
    ChatMessage,
    /// Supported, canonical `Call` carrying a valid 16-byte `CallSummary` and valid
    /// `EventIdentity` order key. Eligible for incoming unread counting and sole-item conversation
    /// preview fallback, while never clobbering an earlier `ChatMessage` preview.
    ValidCallSummary,
    /// Bytes failed strict canonical `Inner` decoding/validation, or decoded to a non-chat /
    /// empty-body / signaling-only state frame (`Service`, `Delete`, `Reaction`, `Receipt`,
    /// `Typing`, `Control`, `Surface`, `Task`, `SelfSync`, `CallControl`, empty-text `Message`, or
    /// `Edit` without a renderable `replacement`). Excluded from both unread counting and
    /// conversation preview selection.
    Excluded,
}

/// Classify `bytes` using the exact same canonical `Inner` and media rules as
/// `RamfluxClient::decode_generated_inner`, plus content renderability checks matching
/// `typed_messages.rs` and `list_facts.rs`.
#[must_use]
pub fn classify_renderable_inner(bytes: &[u8]) -> RenderableInnerClass {
    if bytes.len() > validation::MAX_INNER_BYTES {
        return RenderableInnerClass::Excluded;
    }
    let Ok(scanned) = validation::scan_inner(bytes) else {
        return RenderableInnerClass::Excluded;
    };
    if scanned.outcome != ScanOutcome::Supported {
        return RenderableInnerClass::Excluded;
    }
    let Ok(inner) = Inner::decode(bytes) else {
        return RenderableInnerClass::Excluded;
    };
    let Some(event_identity) = inner.identity.as_ref() else {
        return RenderableInnerClass::Excluded;
    };
    if event_identity.id.len() != 32 {
        return RenderableInnerClass::Excluded;
    }
    let Ok(decoded_content) = registry::decode_body(inner.kind, &inner.body, inner.layer) else {
        return RenderableInnerClass::Excluded;
    };
    classify_decoded_content(event_identity, &decoded_content)
}

fn classify_decoded_content(
    event_identity: &EventIdentity,
    decoded: &Content,
) -> RenderableInnerClass {
    match decoded.value.as_ref() {
        Some(content::Value::Message(message)) => {
            if is_valid_renderable_message(message) {
                RenderableInnerClass::ChatMessage
            } else {
                RenderableInnerClass::Excluded
            }
        }
        Some(content::Value::Edit(edit)) => {
            if edit.replacement.as_ref().is_some_and(is_valid_renderable_message) {
                RenderableInnerClass::ChatMessage
            } else {
                RenderableInnerClass::Excluded
            }
        }
        Some(content::Value::Call(call_frame)) => {
            if is_valid_call_summary(event_identity, call_frame) {
                RenderableInnerClass::ValidCallSummary
            } else {
                RenderableInnerClass::Excluded
            }
        }
        _ => RenderableInnerClass::Excluded,
    }
}

fn is_valid_renderable_message(message: &Message) -> bool {
    if message.media.len() > 16 {
        return false;
    }
    for reference in &message.media {
        if reference.encoded_len() > large_attachment::MAX_MANIFEST_BYTES {
            return false;
        }
        if large_attachment::MediaRef::decode(reference.encode_to_vec().as_slice()).is_err() {
            return false;
        }
    }
    !message.media.is_empty() || !message.text.trim().is_empty()
}

fn is_valid_call_summary(event_identity: &EventIdentity, call_frame: &Call) -> bool {
    let Some(call::Payload::Summary(summary)) = call_frame.payload.as_ref() else {
        return false;
    };
    summary.call_id.len() == 16 && identity::order_key(event_identity).is_ok()
}

/// Encode a canonical `Inner` frame at `COMPILED_LAYER` with `identity` and `content`.
///
/// # Errors
/// Returns [`validation::ValidationError`] if `content` fails structural body encoding.
pub fn encode_canonical_inner(
    identity: Option<EventIdentity>,
    content: &Content,
) -> Result<Vec<u8>, validation::ValidationError> {
    let (kind, body) = registry::encode_body(content)?;
    Ok(Inner { layer: registry::COMPILED_LAYER, kind, identity, body }.encode_to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{
        CallAction, CallActionRinging, CallControl, CallSummary, CallSummaryOutcome, Edit,
        MessageRef, QualifiedDevice, Service,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn sample_identity() -> EventIdentity {
        EventIdentity {
            id: vec![0x42; 32],
            conversation_id: "dm:test".into(),
            author: Some(QualifiedDevice {
                account_anchor: "a".repeat(43),
                device_id: "desktop".into(),
                device_epoch: 1,
            }),
            device_sequence: 7,
            hlc: 1_798_274_770_000_u64 << 16,
        }
    }

    #[test]
    fn classify_renderable_inner_matches_full_decode_and_rejects_empty_or_signaling_frames()
    -> TestResult {
        let id = sample_identity();

        // Positive control 1: canonical text message -> ChatMessage.
        let chat = encode_canonical_inner(
            Some(id.clone()),
            &Content {
                value: Some(content::Value::Message(Message {
                    text: "Hello Aura".into(),
                    erasure_nonce: vec![0x11; 32],
                    ..Default::default()
                })),
            },
        )?;
        assert_eq!(classify_renderable_inner(&chat), RenderableInnerClass::ChatMessage);

        // Positive control 2: canonical Edit with non-empty replacement -> ChatMessage.
        let edited = encode_canonical_inner(
            Some(id.clone()),
            &Content {
                value: Some(content::Value::Edit(Edit {
                    target: Some(MessageRef {
                        id: vec![0x42; 32],
                        conversation_id: "dm:test".into(),
                        author_anchor: "a".repeat(43),
                    }),
                    revision: 1,
                    previous_content_digest: vec![0x22; 32],
                    replacement: Some(Message {
                        text: "Updated".into(),
                        erasure_nonce: vec![0x33; 32],
                        ..Default::default()
                    }),
                })),
            },
        )?;
        assert_eq!(classify_renderable_inner(&edited), RenderableInnerClass::ChatMessage);

        // Positive control 3: valid 16-byte CallSummary -> ValidCallSummary.
        let summary = encode_canonical_inner(
            Some(id.clone()),
            &Content {
                value: Some(content::Value::Call(Call {
                    payload: Some(call::Payload::Summary(CallSummary {
                        call_id: vec![0x99; 16],
                        outcome: CallSummaryOutcome::Missed as i32,
                        created_at: 1_798_274_770,
                        ended_at: 1_798_274_775,
                        ..Default::default()
                    })),
                })),
            },
        )?;
        assert_eq!(classify_renderable_inner(&summary), RenderableInnerClass::ValidCallSummary);

        // Negative control 1: outer scan_inner succeeds (`kind == 1`), but missing 32-byte identity
        // causes decode_generated_inner to fail -> Excluded.
        let missing_identity = encode_canonical_inner(
            None,
            &Content {
                value: Some(content::Value::Message(Message {
                    text: "No identity".into(),
                    erasure_nonce: vec![0x11; 32],
                    ..Default::default()
                })),
            },
        )?;
        assert_eq!(validation::scan_inner(&missing_identity)?.kind, 1);
        assert_eq!(classify_renderable_inner(&missing_identity), RenderableInnerClass::Excluded);

        // Negative control 2: empty/whitespace-only Message with no media -> Excluded.
        let empty_text = encode_canonical_inner(
            Some(id.clone()),
            &Content {
                value: Some(content::Value::Message(Message {
                    text: "   ".into(),
                    erasure_nonce: vec![0x11; 32],
                    ..Default::default()
                })),
            },
        )?;
        assert_eq!(classify_renderable_inner(&empty_text), RenderableInnerClass::Excluded);

        // Negative control 3: CallControl signaling frame (`kind == 11`) is NOT a CallSummary -> Excluded.
        let call_control = encode_canonical_inner(
            Some(id.clone()),
            &Content {
                value: Some(content::Value::Call(Call {
                    payload: Some(call::Payload::Control(CallControl {
                        call_id: "call-1".into(),
                        seq: 1,
                        body: Some(CallAction {
                            value: Some(super::super::call_action::Value::Ringing(
                                CallActionRinging {},
                            )),
                        }),
                        ..Default::default()
                    })),
                })),
            },
        )?;
        assert_eq!(validation::scan_inner(&call_control)?.kind, 11);
        assert_eq!(classify_renderable_inner(&call_control), RenderableInnerClass::Excluded);

        // Negative control 4: Service (`kind == 2`) and plain fallback text -> Excluded.
        let service = encode_canonical_inner(
            Some(id),
            &Content {
                value: Some(content::Value::Service(Service { action: 1, ..Default::default() })),
            },
        )?;
        assert_eq!(classify_renderable_inner(&service), RenderableInnerClass::Excluded);
        assert_eq!(classify_renderable_inner(b"[Task rejected]"), RenderableInnerClass::Excluded);
        Ok(())
    }
}
