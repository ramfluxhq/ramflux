// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Descriptor traversal before prost can discard unknown peer fields.
use super::{
    registry,
    validation::{
        MAX_DEPTH, MAX_ENTITIES, MAX_MEDIA, MAX_TEXT_BYTES, ScanOutcome, ValidationError,
    },
    wire,
};
use prost_reflect::{FieldDescriptor, Kind, MessageDescriptor};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn scan(
    descriptor: &MessageDescriptor,
    bytes: &[u8],
    layer: u32,
    depth: usize,
) -> Result<ScanOutcome, ValidationError> {
    scan_context(
        descriptor,
        bytes,
        layer,
        depth,
        !matches!(
            descriptor.name(),
            "MessageRequest" | "SendMessage" | "MessageUpdate" | "Content"
        ),
    )
}

fn scan_context(
    descriptor: &MessageDescriptor,
    bytes: &[u8],
    layer: u32,
    depth: usize,
    private_body: bool,
) -> Result<ScanOutcome, ValidationError> {
    message_limits(descriptor, bytes, depth)?;
    let mut input = bytes;
    let mut previous = 0;
    let mut counts = BTreeMap::<u32, usize>::new();
    let mut choices = BTreeSet::new();
    let mut outcome = ScanOutcome::Supported;
    let mut revision_nonce_length = 0;
    let (mut operation, mut payload) = (0, 0);
    let mut object_key: Option<&str> = None;
    let mut map_keys = BTreeMap::<u32, &str>::new();
    while !input.is_empty() {
        let field = wire::field(&mut input)?;
        if field.tag < previous {
            return Err(ValidationError::NonCanonical);
        }
        previous = field.tag;
        if descriptor.name() == "Message" && field.tag == 17 {
            revision_nonce_length = field.bytes.len();
        }
        let Some(schema) = descriptor.get_field(field.tag) else {
            outcome = ScanOutcome::Unsupported;
            continue;
        };
        let count = counts.entry(field.tag).or_default();
        *count += 1;
        if *count > 1 && !schema.is_list() && !schema.is_map() {
            return Err(ValidationError::NonCanonical);
        }
        if let Some(oneof) = schema.containing_oneof()
            && !choices.insert(oneof.full_name().to_string())
        {
            return Err(ValidationError::MissingChoice);
        }
        collection_cap(descriptor.name(), schema.name(), *count)?;
        if schema.is_map() {
            let key = json_member_key(field.bytes)?;
            if map_keys.get(&field.tag).is_some_and(|previous| *previous >= key) {
                return Err(ValidationError::NonCanonical);
            }
            map_keys.insert(field.tag, key);
        }
        if descriptor.name() == "JsonObject" && schema.name() == "members" {
            let key = json_member_key(field.bytes)?;
            if object_key.is_some_and(|previous| {
                previous.encode_utf16().cmp(key.encode_utf16()) != std::cmp::Ordering::Less
            }) {
                return Err(ValidationError::NonCanonical);
            }
            object_key = Some(key);
        }
        if descriptor.name() == "FriendControl"
            && schema.name() == "action"
            && !(1..=5).contains(&field.scalar)
        {
            outcome = ScanOutcome::Unsupported;
        }
        if registry::field_layer(descriptor.name(), field.tag).is_none_or(|first| first > layer) {
            outcome = ScanOutcome::Unsupported;
        }
        if scan_field(&schema, &field, layer, depth, private_body)? == ScanOutcome::Unsupported {
            outcome = ScanOutcome::Unsupported;
        }
        if descriptor.name() == "Control" {
            if field.tag == 1 {
                operation = field.scalar;
            } else if field.tag >= 16 {
                payload = field.tag;
            }
        }
    }
    if descriptor.name() == "Message" {
        let forbidden = !private_body || counts.contains_key(&16);
        if (forbidden && counts.contains_key(&17))
            || (!forbidden && layer >= 3 && revision_nonce_length != 32)
        {
            return Err(ValidationError::Content);
        }
    }
    if outcome == ScanOutcome::Supported {
        for oneof in descriptor.oneofs().filter(|oneof| !oneof.is_synthetic()) {
            if !choices.contains(oneof.full_name()) {
                return Err(ValidationError::MissingChoice);
            }
        }
        if descriptor.name() == "Control" {
            match registry::CONTROLS
                .iter()
                .find(|binding| u64::from(binding.operation) == operation)
            {
                // A known operation with the wrong arm is a hard refusal.
                Some(binding) if binding.tag != payload => {
                    return Err(ValidationError::Operation);
                }
                // An operation this build does not know is retained, not malformed.
                None => outcome = ScanOutcome::Unsupported,
                Some(_) => {}
            }
        }
    }
    Ok(outcome)
}

fn message_limits(
    descriptor: &MessageDescriptor,
    bytes: &[u8],
    depth: usize,
) -> Result<(), ValidationError> {
    if depth > MAX_DEPTH {
        return Err(ValidationError::Limit);
    }
    if matches!(descriptor.name(), "Task" | "Surface") && bytes.len() > 30_720 {
        return Err(ValidationError::Limit);
    }
    if descriptor.name() == "MediaRef" {
        let (mut width, mut height) = (None, None);
        let mut input = bytes;
        while !input.is_empty() {
            let field = wire::field(&mut input)?;
            if matches!(field.tag, 9 | 10) {
                let value = u32::try_from(field.scalar).map_err(|_| ValidationError::Content)?;
                if field.tag == 9 {
                    width = Some(value);
                } else {
                    height = Some(value);
                }
            }
        }
        super::media_metadata::validate_dimensions(width, height)?;
    }
    if descriptor.name() == "GroupKeyDistribution" && bytes.len() > 4096 {
        return Err(ValidationError::Limit);
    }
    Ok(())
}

fn collection_cap(message: &str, field: &str, count: usize) -> Result<(), ValidationError> {
    let maximum = match (message, field) {
        ("Message", "entities") => MAX_ENTITIES,
        ("Message", "media") => MAX_MEDIA,
        _ => super::validation::MAX_INNER_BYTES / 2,
    };
    if count > maximum { Err(ValidationError::Limit) } else { Ok(()) }
}

fn scan_field(
    schema: &FieldDescriptor,
    field: &wire::Field<'_>,
    layer: u32,
    depth: usize,
    private_body: bool,
) -> Result<ScanOutcome, ValidationError> {
    let expected = match schema.kind() {
        Kind::Double | Kind::Fixed64 | Kind::Sfixed64 => 1,
        Kind::String | Kind::Bytes | Kind::Message(_) => 2,
        Kind::Float | Kind::Fixed32 | Kind::Sfixed32 => 5,
        _ => 0,
    };
    if field.wire != expected {
        return Err(ValidationError::Malformed);
    }
    if !schema.supports_presence()
        && !schema.is_list()
        && !schema.is_map()
        && ((expected == 0 && field.scalar == 0)
            || (expected == 2 && field.bytes.is_empty())
            || (matches!(expected, 1 | 5) && field.bytes.iter().all(|byte| *byte == 0)))
    {
        return Err(ValidationError::NonCanonical);
    }
    match schema.kind() {
        Kind::Message(message) => {
            return scan_context(
                &message,
                field.bytes,
                layer,
                depth + 1,
                private_body
                    && !(schema.parent_message().name() == "SelfSync" && schema.name() == "draft"),
            );
        }
        Kind::Enum(enumeration) => {
            let signed = i64::from_le_bytes(field.scalar.to_le_bytes());
            if i32::try_from(signed).ok().and_then(|number| enumeration.get_value(number)).is_none()
            {
                return Ok(ScanOutcome::Unsupported);
            }
        }
        Kind::Bool if field.scalar > 1 => return Err(ValidationError::Malformed),
        Kind::Uint32 | Kind::Sint32 if field.scalar > u64::from(u32::MAX) => {
            return Err(ValidationError::Malformed);
        }
        Kind::Int32 if i32::try_from(i64::from_le_bytes(field.scalar.to_le_bytes())).is_err() => {
            return Err(ValidationError::Malformed);
        }
        Kind::String => validate_string(schema, field.bytes)?,
        Kind::Bytes => {
            let cap = match (schema.parent_message().name(), schema.name()) {
                ("Thumbnail", "encoded_image") => 16 * 1024,
                (_, "native_authority_proof") | ("CallControl", "call_start") => 8 * 1024,
                ("NativeGroupSnapshot", "canonical") => crate::group_state::MAX_GROUP_STATE_BYTES,
                ("NativeCustodyManifest", "canonical") => super::validation::MAX_INNER_BYTES,
                (name, "canonical") if name.starts_with("Native") => 8 * 1024,
                _ => super::validation::MAX_INNER_BYTES,
            };
            if field.bytes.len() > cap {
                return Err(ValidationError::Limit);
            }
        }
        _ => {}
    }
    Ok(ScanOutcome::Supported)
}

fn validate_string(schema: &FieldDescriptor, bytes: &[u8]) -> Result<(), ValidationError> {
    let identifier = schema.name().ends_with("_id")
        || schema.name().ends_with("_anchor")
        || schema.name().ends_with("_principal")
        || schema.name().ends_with("_device")
        || matches!(
            schema.name(),
            "id" | "device"
                | "account_anchor"
                | "principal"
                | "conversation"
                | "group"
                | "root"
                | "requester"
                | "assignee"
                | "author"
                | "proposer"
                | "sender"
                | "receiver"
        );
    if bytes.len() > if identifier { 256 } else { MAX_TEXT_BYTES } {
        return Err(ValidationError::Limit);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ValidationError::Malformed)?;
    if identifier && text.chars().any(char::is_control) {
        return Err(ValidationError::Content);
    }
    if schema.parent_message().name() == "Reaction" && schema.name() == "token" {
        super::validation::validate_reaction_token(text)?;
    }
    if schema.parent_message().name() == "JsonValue" && schema.name() == "number" {
        let value: serde_json::Value =
            serde_json::from_str(text).map_err(|_| ValidationError::Content)?;
        if !value.is_number() {
            return Err(ValidationError::Content);
        }
        if value.to_string().as_bytes() != bytes {
            return Err(ValidationError::NonCanonical);
        }
        super::super::validate_i_json_value(&value).map_err(|_| ValidationError::Content)?;
    }
    Ok(())
}

fn json_member_key(mut bytes: &[u8]) -> Result<&str, ValidationError> {
    let mut key = "";
    while !bytes.is_empty() {
        let field = wire::field(&mut bytes)?;
        if field.tag == 1 {
            key = std::str::from_utf8(field.bytes).map_err(|_| ValidationError::Malformed)?;
        }
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message as _;

    #[test]
    fn native_snapshot_and_custody_leaves_preserve_other_leaf_caps()
    -> Result<(), Box<dyn std::error::Error>> {
        let pool = prost_reflect::DescriptorPool::decode(super::super::FILE_DESCRIPTOR_SET)?;
        for name in ["NativeGroupSnapshot", "NativeCustodyManifest", "NativeGroupActor"] {
            let descriptor = pool
                .all_messages()
                .find(|value| value.name() == name)
                .ok_or("native descriptor missing")?;
            let cap = if name == "NativeGroupSnapshot" {
                crate::group_state::MAX_GROUP_STATE_BYTES
            } else if name == "NativeCustodyManifest" {
                super::super::validation::MAX_INNER_BYTES
            } else {
                8192
            };
            for size in [cap, cap + 1] {
                let bytes = super::super::NativeGroupSnapshot { canonical: vec![b'x'; size] }
                    .encode_to_vec();
                let result = scan(&descriptor, &bytes, 3, 0);
                if size == cap {
                    assert_eq!(result?, ScanOutcome::Supported, "{name} at cap");
                } else {
                    assert_eq!(result, Err(ValidationError::Limit), "{name} beyond cap");
                }
            }
        }
        Ok(())
    }

    #[test]
    fn group_distribution_is_bounded_before_native_parsing()
    -> Result<(), Box<dyn std::error::Error>> {
        let pool = prost_reflect::DescriptorPool::decode(super::super::FILE_DESCRIPTOR_SET)?;
        let descriptor = pool
            .all_messages()
            .find(|value| value.name() == "GroupKeyDistribution")
            .ok_or("distribution descriptor missing")?;
        for size in [4093, 4094] {
            // Tag + minimal two-byte length produce exactly cap / cap+1.
            let bytes = super::super::GroupKeyDistribution {
                sender_key_seed: vec![1; size],
                ..Default::default()
            }
            .encode_to_vec();
            assert_eq!(bytes.len(), size + 3);
            let result = scan(&descriptor, &bytes, 3, 0);
            if size == 4093 {
                assert_eq!(result?, ScanOutcome::Supported);
            } else {
                assert_eq!(result, Err(ValidationError::Limit));
            }
        }
        Ok(())
    }
}
