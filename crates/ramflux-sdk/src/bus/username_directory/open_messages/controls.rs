// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Contact controls share the sealed-copy journal and cost worker with open text.
use super::{Intent, SdkError, enqueue_client, message_id, withdrawal};
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ControlSend {
    pub source_key: String,
    pub request_id: String,
    pub request: bool,
    pub peer_root: String,
    pub principal_id: String,
    pub conversation_id: String,
    pub body: Vec<u8>,
    pub expires_at: i64,
}
pub(crate) fn enqueue_control(
    client: &crate::RamfluxClient,
    control: ControlSend,
) -> Result<(), SdkError> {
    let operation = control.source_key.clone();
    let intent = Intent {
        message_id: message_id(&client.own_account_anchor()?, &operation)?,
        operation_id: operation,
        peer_root: control.peer_root.clone(),
        principal_id: control.principal_id.clone(),
        conversation_id: control.conversation_id.clone(),
        text: zeroize::Zeroizing::new(String::new()),
        placement: "requests".into(),
        permission: None,
        withdrawal_revision: withdrawal(client, &control.conversation_id)?,
        needs_work: true,
        grant_reply: false,
        expires_at: control.expires_at,
        control: Some(control),
        state: "pending".into(),
        completed: false,
        last_error: None,
        copies: Vec::new(),
        targets: None,
    };
    enqueue_client(client, intent)?;
    Ok(())
}

pub(crate) fn clear_refused_control(
    client: &crate::RamfluxClient,
    source_key: &str,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    let key = format!("reach/outbox/{}", message_id(&client.own_account_anchor()?, source_key)?);
    if let Some(existing) = db.load_actor_state::<Intent>(&key)?
        && existing.control.is_some()
        && existing.state == "refused"
    {
        db.remove_actor_state(&key)?;
    }
    Ok(())
}
