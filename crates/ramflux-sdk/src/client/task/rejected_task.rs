// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded no-role tombstones keep unrelated conversation traffic out of peer holdback.
use super::{carrier::Carrier, scoped};
use crate::{RamfluxClient, SdkError};
use ramflux_protocol::TaskEventBody;
use serde_json::{Value, json};
impl RamfluxClient {
    pub(super) fn remember_task_no_role(&self, c: &Carrier) -> Result<(), SdkError> {
        let event = c.event()?;
        let TaskEventBody::Start(start) = event.event() else {
            return Ok(());
        };
        let db = self.account_db()?;
        let key = scoped("no_role", &c.conversation_id, event.event().task_id())?;
        if db.load_actor_state::<Value>(&key)?.is_none_or(|old| old["source"] != c.principal_id) {
            db.persist_actor_state(
                &key,
                &json!({"source":c.principal_id,"starter":c.principal_id,"requester":start.requester,"assignee":start.assignee,"at":crate::time::now_unix_timestamp()}),
            )?;
        }
        db.prune_task_no_role(crate::time::now_unix_timestamp())?;
        Ok(())
    }
    pub(super) fn task_has_no_local_role(&self, c: &Carrier) -> Result<bool, SdkError> {
        if self
            .task_history(&c.conversation_id, c.event()?.event().task_id())?
            .state()?
            .task()
            .is_some()
        {
            return Ok(false);
        }
        let event = c.event()?;
        let db = self.account_db()?;
        let row = db
            .load_actor_state::<Value>(&scoped(
                "no_role",
                &c.conversation_id,
                event.event().task_id(),
            )?)?
            .or(db.load_actor_state::<Value>(&scoped(
                "no_role",
                &c.conversation_id,
                &serde_json::to_string(&(event.event().task_id(), &c.principal_id))?,
            )?)?);
        let Some(row) = row else {
            return Ok(false);
        };
        if row["at"]
            .as_i64()
            .is_none_or(|at| crate::time::now_unix_timestamp().saturating_sub(at) >= 7 * 86400)
        {
            return Ok(false);
        }
        if matches!(event.event(), TaskEventBody::Start(_)) {
            return Ok(row["source"] == c.principal_id);
        }
        // No follow-up can change the endpoint roles established by a rejected Start.
        Ok(true)
    }
}
