// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Visible group inputs, context revisions and membership revocation.
use crate::loop_guard::{AuthorKind, Verdict};
use crate::{
    AgentBus, AgentHost, ConversationInput, EngineInput, EngineProvider, Error, InboundDisposition,
    Result, participant,
};
use ramflux_sdk::LocalBusFrame;
use serde_json::Value;
struct GroupInbound<'a> {
    conversation_id: &'a str,
    message_id: &'a str,
    own_anchor: &'a str,
    now_ms: u64,
}
impl<E: EngineProvider> AgentHost<E> {
    async fn group_post(
        &mut self,
        bus: &mut impl AgentBus,
        event: &LocalBusFrame,
        seq: u64,
        now_ms: u64,
    ) -> Result<()> {
        let post = &event.body["post"];
        if !matches!(post["kind"].as_str(), Some("text" | "attachment")) {
            return Ok(());
        }
        let group = participant::field(&event.body, "group_id")?;
        let id = participant::field(post, "post_id")?;
        let sequence = post["log_seq"].as_u64().ok_or(Error::State)?;
        participant::identity(bus, &mut self.state, &self.config.account_id).await?;
        let Some(current) = crate::group_history::at(bus, group, id, sequence).await? else {
            return Ok(());
        };
        // Replay cannot resurrect an old version after an edit or deletion.
        if current["state"] != "visible"
            || current["body"] != post["body"]
            || current["revision"] != post["revision"]
        {
            return Ok(());
        }
        let anchor = self.group_self_anchor(bus, group).await?;
        if current["author"]["is_me"] == true || current["author"]["anchor"] == anchor {
            self.observe_group_output(bus, group, &current, &anchor, now_ms).await?;
            return Ok(());
        }
        let mentioned = participant::group_mentions(&current, &anchor);
        let reply_author = participant::group_reply_author(bus, group, &current, &anchor).await?;
        let addressed =
            crate::bridge::map_in::group_forward(mentioned, reply_author.as_deref(), &anchor);
        if addressed
            && crate::group_history::is_reset(current["body"].as_str().unwrap_or_default())
            && !crate::group_history::reset_allowed(
                bus,
                group,
                participant::field(&current["author"], "anchor")?,
                self.owner_account.as_deref(),
            )
            .await?
        {
            eprintln!("agent host group reset dropped count=1 reason=role");
            return Ok(());
        }
        self.forward_group(bus, &current, GroupForward { group, id, addressed, seq, now_ms }).await
    }

    async fn observe_group_output(
        &mut self,
        bus: &mut impl AgentBus,
        group: &str,
        post: &Value,
        anchor: &str,
        now_ms: u64,
    ) -> Result<()> {
        for peer in outgoing_agent_targets(bus, group, post).await? {
            self.loop_guard.outgoing(
                group,
                anchor,
                &peer,
                participant::field(post, "post_id")?,
                now_ms,
            );
        }
        Ok(())
    }

    async fn group_post_state(
        &mut self,
        bus: &mut impl AgentBus,
        event: &LocalBusFrame,
        now_ms: u64,
    ) -> Result<()> {
        if event.body["state"] != "sent" {
            return Ok(());
        }
        let group = participant::field(&event.body, "group_id")?;
        let id = participant::field(&event.body, "post_id")?;
        let Some(sequence) = event.body["log_seq"].as_u64() else { return Ok(()) };
        let Some(post) = crate::group_history::at(bus, group, id, sequence).await? else {
            return Ok(());
        };
        if !matches!(post["kind"].as_str(), Some("text" | "attachment")) {
            return Ok(());
        }
        let anchor = self.group_self_anchor(bus, group).await?;
        if post["author"]["is_me"] == true || post["author"]["anchor"] == anchor {
            self.observe_group_output(bus, group, &post, &anchor, now_ms).await?;
        }
        Ok(())
    }

    async fn forward_group(
        &mut self,
        bus: &mut impl AgentBus,
        post: &Value,
        input: GroupForward<'_>,
    ) -> Result<()> {
        let GroupForward { group, id, addressed, seq, now_ms } = input;
        if self.engine.inbound_disposition(group, id) == InboundDisposition::Settled {
            return Ok(());
        }
        let Some(conversation) = participant::conversation(bus, &self.state, group).await? else {
            return Ok(());
        };
        if self.engine.dm_text_only() && !self.engine.bridge_lifecycle() {
            return Ok(());
        }
        if let (Some(window), Some(sent)) =
            (self.engine.dedup_window_ms(), post["appended_at"].as_u64())
            && now_ms.saturating_sub(sent) > window
        {
            return Ok(());
        }
        if addressed && self.is_stale_catchup_message(seq, post["appended_at"].as_u64(), now_ms) {
            eprintln!("agent host skipped a stale pre-reconnect group mention older than 180s");
            return Ok(());
        }
        let text = post["body"].as_str().ok_or(Error::MalformedField("text"))?;
        if text.len() > crate::config::MAX_TEXT_BYTES {
            return Ok(());
        }
        let anchor = self.group_self_anchor(bus, group).await?;
        let inbound =
            GroupInbound { conversation_id: group, message_id: id, own_anchor: &anchor, now_ms };
        if !self.group_loop_admit(post, participant::field(&post["author"], "anchor")?, &inbound) {
            return Ok(());
        }
        if self.engine.is_bridge() {
            self.engine.set_sender(participant::group_post_sender(post)?)?;
            let count = conversation["member_count"]
                .as_u64()
                .and_then(|count| u32::try_from(count).ok())
                .ok_or(Error::State)?;
            let chat = crate::bridge::map_in::chat_body(
                "group",
                group,
                conversation["title"].as_str(),
                count,
                addressed,
            )?;
            self.engine.set_inbound_facts(
                chat,
                post["reply_to"].as_str().map(str::to_owned),
                post["log_seq"].as_u64(),
                Some(participant::field(post, "post_id")?.to_owned()),
            )?;
            if !addressed {
                self.engine
                    .set_context_attachments(post["attachments"].as_array().ok_or(Error::State)?)?;
            }
        }
        let name = participant::group_display_name(post);
        let events = self
            .engine
            .submit_with_bus(
                bus,
                &self.state,
                EngineInput {
                    conversation: ConversationInput {
                        conversation_id: group,
                        message_id: id,
                        text,
                    },
                    sender_display_name: &name,
                    chat_kind: "group",
                    mentioned: addressed,
                },
                now_ms,
            )
            .await?;
        self.engine.bind_submission_seq(group, id, seq);
        self.save_state()?;
        self.handle_engine_events(bus, events, seq, now_ms).await
    }

    async fn group_mutation(
        &mut self,
        bus: &mut impl AgentBus,
        event: &LocalBusFrame,
        seq: u64,
        now_ms: u64,
    ) -> Result<()> {
        if !self.engine.bridge_lifecycle() {
            return Ok(());
        }
        let group = participant::field(&event.body, "group_id")?;
        participant::identity(bus, &mut self.state, &self.config.account_id).await?;
        if participant::conversation(bus, &self.state, group).await?.is_none() {
            return Ok(());
        }
        let target =
            event.body["post_id"].as_str().or_else(|| event.body["body"]["post_id"].as_str());
        let Some(target) = target.filter(|id| !id.is_empty() && id.len() <= 1024) else {
            eprintln!("agent host group mutation NOT DELIVERED count=1 reason=missing_target");
            return Ok(());
        };
        let edited = event.body["kind"] == "post_edited";
        if !edited {
            // Local queue invalidation needs only the authenticated tombstone target.
            self.engine.drop_unsent_group_context(group, target)?;
        }
        let Some(mut post) = crate::group_history::find(bus, group, target, None).await? else {
            eprintln!("agent host group mutation NOT DELIVERED count=1 reason=history_bound");
            return Ok(());
        };
        if post["author"]["is_me"] == true {
            return Ok(());
        }
        let revision = post["revision"].as_u64().ok_or(Error::State)?;
        if edited
            && (post["state"] != "visible"
                || post["kind"] != "text"
                || post["revision"] != event.body["body"]["revision"]
                || post["body"] != event.body["body"]["text"])
        {
            return Ok(());
        }
        if !edited {
            // The bus tombstone names the source, but carries no authenticated deletion actor.
            // Substituting the original author would misattribute an administrator's deletion.
            eprintln!("agent host group deletion NOT DELIVERED count=1 reason=missing_deleted_by");
            return Ok(());
        }
        let sender = participant::group_post_sender(&post)?;
        let source_time = post["appended_at"].as_u64().ok_or(Error::State)?;
        self.engine.delete_message(group, target, &sender, source_time).await?;
        let old_revision = revision.saturating_sub(1);
        if old_revision > 1 {
            let old = crate::group_history::edit_id(group, target, old_revision);
            self.engine.delete_message(group, &old, &sender, source_time).await?;
        }
        let id = crate::group_history::edit_id(group, target, revision);
        // Group events expose revision and sequence, but not the native edit post id.
        // The host revision identity is stable across replay and never reuses the original id.
        post["reply_to"] = Value::Null;
        post["appended_at"] = post["edited_at"].clone();
        self.forward_group(
            bus,
            &post,
            GroupForward { group, id: &id, addressed: false, seq, now_ms },
        )
        .await
    }
    /// `group.event`: a text post from another member becomes an inbound turn; any other
    /// membership or state change re-checks whether this agent is still in its groups.
    pub(crate) async fn group_event(
        &mut self,
        bus: &mut impl AgentBus,
        event: &LocalBusFrame,
        seq: u64,
        now_ms: u64,
    ) -> Result<()> {
        match event.body["kind"].as_str() {
            Some("post") => self.group_post(bus, event, seq, now_ms).await,
            Some("post_deleted" | "post_edited") => {
                self.group_mutation(bus, event, seq, now_ms).await
            }
            Some("post_state") => self.group_post_state(bus, event, now_ms).await,
            Some("read") => Ok(()),
            _ => {
                self.group_departure(bus, event, seq, now_ms).await?;
                self.cancel_removed_conversations(bus, seq, now_ms).await
            }
        }
    }

    /// Membership can end before this group has ever started a bridge turn.
    async fn group_departure(
        &mut self,
        bus: &mut impl AgentBus,
        event: &LocalBusFrame,
        seq: u64,
        now_ms: u64,
    ) -> Result<()> {
        let own_departure = event.body["kind"] == "dissolved"
            || event.body["kind"] == "membership"
                && event.body["body"]["changes"].as_array().is_some_and(|changes| {
                    changes.iter().any(|change| {
                        change["is_me"] == true
                            && matches!(
                                change["change"].as_str(),
                                Some("removed" | "banned" | "device_removed" | "left")
                            )
                    })
                });
        if !own_departure || !self.engine.bridge_lifecycle() {
            return Ok(());
        }
        let group = participant::field(&event.body, "group_id")?;
        if participant::conversation(bus, &self.state, group).await?.is_none() {
            self.engine.bridge_control(group, "agent_revoked", now_ms, seq).await?;
            self.engine.cancel(group).await?;
            self.state.approvals.remove(group);
            self.save_state()?;
        }
        Ok(())
    }

    /// Mentions of the reply being sent, reduced to other current members of the group.
    /// A roster this account may no longer read costs the mentions, never the reply text.
    pub(crate) async fn group_reply_mentions(
        &mut self,
        bus: &mut impl AgentBus,
        group: &str,
        message: &str,
    ) -> Result<Vec<String>> {
        let requested = self.engine.reply_mentions(group, message)?;
        if requested.is_empty() {
            return Ok(requested);
        }
        match participant::group_mention_targets(bus, group, requested).await {
            Err(error) if !error.stops_host() && !matches!(error, Error::Bus | Error::Resync) => {
                eprintln!("agent host sent a group reply without mentions: {error}");
                Ok(Vec::new())
            }
            result => result,
        }
    }

    pub(crate) async fn group_self_anchor(
        &mut self,
        bus: &mut impl AgentBus,
        group_id: &str,
    ) -> Result<String> {
        if let Some(anchor) = &self.group_anchor {
            return Ok(anchor.clone());
        }
        let anchor = participant::group_self_anchor(bus, group_id).await?;
        self.group_anchor = Some(anchor.clone());
        Ok(anchor)
    }

    /// Agent-to-agent loop guard for a group post that would be forwarded. Blocked posts stay in
    /// the group; they are only not forwarded to the engine.
    fn group_loop_admit(
        &mut self,
        post: &serde_json::Value,
        author: &str,
        inbound: &GroupInbound<'_>,
    ) -> bool {
        match participant::group_author_kind(post) {
            AuthorKind::Human => {
                self.loop_guard.human_message(inbound.conversation_id);
                true
            }
            AuthorKind::Agent => {
                let admission = self.loop_guard.admit(
                    inbound.conversation_id,
                    inbound.own_anchor,
                    author,
                    inbound.message_id,
                    inbound.now_ms,
                );
                if admission.verdict == Verdict::Forward {
                    return true;
                }
                eprintln!(
                    "agent host loop_guard blocked a group forward: reason={} conversation={} own_anchor={} peer_anchor={} hops={} window={}",
                    admission.verdict.reason(),
                    inbound.conversation_id,
                    inbound.own_anchor,
                    author,
                    admission.hops,
                    admission.window,
                );
                false
            }
        }
    }
}

/// Resolve the other agent only through authenticated group projections. Self-authored posts
/// are observed for hop accounting, but never submitted to the engine.
async fn outgoing_agent_targets(
    bus: &mut impl AgentBus,
    group: &str,
    post: &Value,
) -> Result<Vec<String>> {
    let mut targets = Vec::new();
    if let Some(reply) = post["reply_to"].as_str()
        && let Some(source) =
            crate::group_history::find(bus, group, reply, post["log_seq"].as_u64()).await?
        && source["author"]["ai_flag"] == true
        && source["author"]["is_me"] == false
    {
        targets.push(participant::field(&source["author"], "anchor")?.to_owned());
    }
    let mentions = post["mentions"].as_array().ok_or(Error::State)?;
    if mentions.is_empty() {
        return Ok(targets);
    }
    if mentions.len() > 256 {
        return Err(Error::Limit);
    }
    let mut cursor = Value::Null;
    for _ in 0..10 {
        let page = bus
            .request(
                "group.members",
                serde_json::json!({"group_id":group,"limit":200,"cursor":cursor}),
                None,
            )
            .await?;
        let rows = page["rows"].as_array().ok_or(Error::State)?;
        if rows.len() > 200 {
            return Err(Error::Limit);
        }
        for row in rows {
            if row["ai_flag"] == true && row["is_me"] == false {
                let anchor = participant::field(row, "anchor")?;
                if mentions.iter().any(|value| value == anchor)
                    && !targets.iter().any(|target| target == anchor)
                {
                    targets.push(anchor.to_owned());
                }
            }
        }
        let next = page["cursor"].clone();
        if next.is_null() {
            return Ok(targets);
        }
        if next == cursor || !next.is_string() {
            return Err(Error::State);
        }
        cursor = next;
    }
    Err(Error::Limit)
}

struct GroupForward<'a> {
    group: &'a str,
    id: &'a str,
    addressed: bool,
    seq: u64,
    now_ms: u64,
}
