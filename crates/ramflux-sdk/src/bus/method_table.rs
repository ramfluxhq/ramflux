// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The single classification and routing registry for local bus methods.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MethodClass {
    LocalRead,
    LocalMutation,
    LocalFirst,
    NeedsNetwork,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MethodRoute {
    Reader,
    Actor,
    Lifecycle,
    Supervisor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Method {
    pub name: &'static str,
    pub class: MethodClass,
    pub route: MethodRoute,
    pub network: NetworkCondition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NetworkCondition {
    Always,
    RelaySelected,
    AuthorityFromNode,
}

macro_rules! methods {
    ($( $class:ident ($condition:ident) => $route:ident: [$($name:literal),* $(,)?]; )*) => {
        pub(super) const METHODS: &[Method] = &[
            $($(Method { name: $name, class: MethodClass::$class, route: MethodRoute::$route, network:NetworkCondition::$condition },)*)*
        ];
        pub(super) fn classify(name: &str) -> Option<Method> {
            static LOOKUP: std::sync::OnceLock<std::collections::HashMap<&'static str, Method>> =
                std::sync::OnceLock::new();
            LOOKUP.get_or_init(|| METHODS.iter().map(|entry| (entry.name, *entry)).collect())
                .get(name).copied()
        }
    };
}

methods! {
    NeedsNetwork(Always) => Supervisor: [
        "agent.group.join",
        "agent.group.leave",
        "account.delete",
        "account.delete_with_recovery",
        "device.unlink_self",
    ];
    LocalRead(Always) => Actor: ["debug.call.key_state"];
    LocalRead(Always) => Reader: ["search.query", "search.index.status"];
    LocalRead(Always) => Supervisor: ["search.cancel", "search.cursor.close", "search.index.rebuild.cancel"];
    LocalRead(Always) => Reader: [
        "attachment.limits",
        "attachment.transfer.list",
        "attachment.import.status",
        "attachment.import.read",
        "attachment.import.export",
    ];
    LocalMutation(Always) => Supervisor: ["attachment.transfer.pause", "attachment.transfer.resume"];
    LocalMutation(Always) => Actor: ["search.index.rebuild"];
    LocalRead(Always) => Actor: ["account.config.get", "diag.residue", "call.media.status", "conversation.send.status"];
    LocalMutation(Always) => Actor: ["call.media.open", "call.media.set_muted", "call.media.set_video", "call.media.set_translation", "call.media.audio_active", "call.media.audio_route", "call.media.close"];
    LocalRead(Always) => Actor: ["call.transport.status", "call.settings.get"];
    LocalMutation(Always) => Actor: ["call.settings.set"];
    LocalMutation(Always) => Supervisor: ["call.transport.video_submit", "call.transport.video_take"];
    LocalRead(Always) => Supervisor: ["call.transport.video_status"];
    LocalMutation(Always) => Supervisor: ["call.transport.push_pcm", "call.transport.push_frame", "call.transport.take_pcm"];
    LocalMutation(Always) => Actor: ["call.transport.close"];
    NeedsNetwork(RelaySelected) => Actor: ["object.put", "object.put.finish", "object.delete"];
    NeedsNetwork(AuthorityFromNode) => Actor: ["attachment.enable"];
    LocalFirst(Always) => Actor: ["object.get", "object.get.begin", "username.mutate", "profile.update", "account.reach.set"];
    LocalRead(Always) => Actor: ["profile.avatar.get", "contact.avatar.get"];
    LocalMutation(Always) => Actor: ["profile.avatar.set", "profile.avatar.remove"];
    LocalRead(Always) => Actor: ["a2i.list_pending", "agent.approval.list", "agent.catalog", "agent.job.list", "agent.job.sessions", "conversation.send.pending", "device.pair.compare", "device.pair.status", "device.transfer.status", "notification.items", "push.keyset.get"];
    LocalMutation(Always) => Actor: [
        "account.config.set",
        "account.presence.note",
        "device.rename",
        "a2i.acknowledge",
        "agent.approval.decide",
        "agent.approval.publish",
        "agent.job.pause",
        "agent.job.remove",
        "agent.job.resume",
        "agent.job.session",
        "agent.pause",
        "agent.progress",
        "agent.turn.stop",
        "agent.resume",
        "agent.update",
        "attachment.import.begin",
        "attachment.import.cancel",
        "attachment.import.finish",
        "attachment.prepare.begin",
        "attachment.prepare.cancel",
        "attachment.prepare.chunk",
        "attachment.prepare.finish",
        "attachment.prepare.renew",
        "attachment.prepare.status",
        "attachment.revoke",
        "bot.install",
        "bot.revoke",
        "bot.trust.add",
        "card.session.dispose",
        "card.session.event",
        "card.session.open",
        "card.session.present",
        "card.session.resume",
        "card.session.slot",
        "card.session.suspend",
        "card.session.update",
        "contact.block",
        "contact.card.export",
        "contact.decline",
        "contact.requests.decline",
        "contact.reject",
        "contact.remove",
        "contact.requests.policy.set",
        "contact.unblock",
        "contact.verify",
        "conversation.archive",
        "conversation.disappearing.expire",
        "conversation.disappearing.set",
        "conversation.hide",
        "conversation.mute",
        "conversation.pin",
        "conversation.purge",
        "conversation.save_to_notepad",
        "conversation.transcribe_voice",
        "device.pair.begin",
        "device.pair.join",
        "device.pair.join_qr.accept",
        "device.pair.approve",
        "device.pair.cancel",
        "device.transfer.begin",
        "device.transfer.join",
        "device.transfer.confirm",
        "device.transfer.cancel",
        "device.transfer.tail_abandon",
        "device.transfer.prepare",
        "device.pair.confirm",
        "device.transfer.affirm",
        "grant.approve",
        "grant.create_standing_approval",
        "grant.deny",
        "grant.request",
        "grant.revoke",
        "grant.revoke_standing_approval",
        "debug.mls.key_package",
        "debug.mls.group.device_schedule",
        "debug.mls.group.device_prepare",
        "debug.mls.group.device_submit",
        "debug.mls.create",
        "debug.mls.add",
        "debug.mls.bulk_add",
        "debug.mls.join",
        "debug.mls.send",
        "debug.mls.receive",
        "debug.mls.update",
        "debug.mls.leave",
        "debug.mls.commit_pending",
        "debug.mls.remove",
        "debug.mls.status",
        "debug.mls.observe",
        "debug.mls.export",
        "debug.mls.trust_pinned",
        "debug.mls.welcome",
        "debug.mls.check_leaf",
        "debug.mls.refresh_heads",
        "debug.mls.self_update",
        "debug.mls.drop_state",
        "debug.mls.submit_at",
        "debug.mls.create_as",
        "debug.mls.submit_garbage",
        "debug.mls.leaf_age",
        "debug.mls.deliver_reordered",
        "debug.mls.seal_count",
        "itest.migration.approve_once",
        "itest.agent.approve_once",
        "mcp.approval.denied",
        "mcp.approval.granted",
        "mcp.server.add",
        "mcp.tool.started",
        "message.focus", "message.delete",
        "message.receipt.delivered",
        "message.receipt.read",
        "message.voice_played",
        "object.get.finish",
        "object.get.read",
        "object.put.begin",
        "object.put.chunk",
        "task.decision.prove",
    ];
    LocalMutation(Always) => Lifecycle: [
        "account.lock",
        "account.passphrase.rotate",
        "account.sign_out",
        "account.unlock",
    ];
    LocalMutation(Always) => Supervisor: [
        "account.app_lock.configure",
        "account.app_lock.lifecycle",
        "account.app_lock.lock",
        "account.export_agent_credentials",
        "account.remove_local",
        "account.switch",
        "daemon.stop",
        "device.pair.join_qr",
        "device.pair.join_qr.cancel",
        "network.changed",
        "node.confirm",
        "node.remove",
        "node.set_default",
        "node.set_enabled",
        "subscription.open",
        "voice.asr_models.clear",
    ];
    LocalRead(Always) => Reader: [
        "a2i.list",
        "account.status",
        "bot.list",
        "bus.subscribe",
        "call.list",
        "contact.list",
        "contact.rejected",
        "contact.requests.list",
        "contact.requests.policy.get",
        "contact.verification.status",
        "conversation.security",
        "conversation.directory",
        "conversation.dm.id",
        "conversation.list",
        "conversation.notepad.get",
        "device.list",
        "grant.list",
        "grant.list_standing_approvals",
        "identity.directory",
        "mcp.approval.list",
        "mcp.audit.list",
        "mcp.server.list",
        "mcp.server.refresh",
        "mcp.tool.list",
        "message.franking_evidence",
        "message.read",
        "object.directory",
        "object.get.status",
        "object.list",
        "object.put.status",
        "object.transfer.status",
        "stream.read",
        "surface.get",
        "surface.list",
        "sync.status.get",
        "task.get",
        "task.list",
    ];
    LocalRead(Always) => Supervisor: [
        "diag.export",
        "diag.snapshot",
        "account.app_lock.state",
        "account.list",
        "daemon.status",
        "device.pair.join_qr.status",
        "node.list",
        "voice.asr_models.status",
    ];
    NeedsNetwork(Always) => Actor: [
        "conversation.start", "contact.requests.reply", "account.reach.get", "username.status", "username.resolve", "username.contact.add",
        "a2i.append",
        "call.answer",
        "call.hangup",
        "call.invite",
        "call.reject",
        "contact.accept",
        "contact.add",
        "contact.card.import",
        "contact.request",
        "contact.safety_number",
        "device.activity.report",
        "device.notifications.cleared",
        "device.push_policy.set",
        "device.push_route.set",
        "device.push_route.test",
        "device.refresh",
        "device.revoke",
        "device.sync.export",
        "message.ack",
        "message.receive",
        "message.submit",
        "conversation.send",
        "contact.trust.accept_change",
        "conversation.edit",
        "conversation.react",
        "conversation.reply",
        "conversation.delete",
        "object.fetch",
        "object.import",
        "object.revoke",
        "object.share",
        "object.transfer.resume",
        "card.session.submit",
        "surface.action",
        "surface.request_resync",
        "surface.resync",
        "surface.send",
        "task.accept",
        "task.cancel",
        "task.decline",
        "task.propose",
        "task.resolve",
        "task.start",
        "task.update",
    ];
    NeedsNetwork(Always) => Supervisor: [
        "account.create",
        "node.add",
        "node.probe",
    ];
    LocalRead(Always) => Reader: [
        "group.bans.list",
        "group.history",
        "group.info",
        "group.invite.list",
        "group.join.pending",
        "group.list",
        "group.members",
    ];
    LocalRead(Always) => Actor: [
        "group.avatar.get",
    ];
    LocalMutation(Always) => Actor: [
        "group.archive",
        "group.hide",
        "group.mark_read",
        "group.pin",
        "group.purge",
        "group.voice_played",
    ];
    NeedsNetwork(Always) => Actor: [
        "group.avatar.set",
        "group.avatar.clear",
        "group.catch_up",
        "group.create",
        "group.invite.create",
        "group.invite.revoke",
        "group.join",
        "group.join.cancel",
        "group.requests.decline",
        "group.leave",
        "group.member.ban",
        "group.member.remove",
        "group.member.unban",
        "group.message.delete",
        "group.message.edit",
        "group.message.react",
        "group.refresh",
        "group.requests.approve",
        "group.requests.list",
        "group.role.set",
        "group.owner.transfer",
        "group.dissolve",
        "group.send",
        "group.settings.set",
        "group.void",
    ];
}

#[cfg(test)]
mod tests;

/// Evaluates only request parameters and saved account/spool configuration, never connectivity.
pub(super) fn requires_network(
    method: &str,
    params: &serde_json::Value,
    account_has_relay: bool,
    spool_has_relay: Option<bool>,
) -> bool {
    if super::generated_typing::is_request(method, params) {
        return false;
    }
    if matches!(
        method,
        "conversation.send"
            | "conversation.edit"
            | "conversation.react"
            | "conversation.reply"
            | "conversation.delete"
            | "message.delete"
    ) && params
        .get("conversation_id")
        .and_then(serde_json::Value::as_str)
        .is_some_and(ramflux_protocol::message::dm_scope::is_notepad_id)
    {
        return false;
    }
    let Some(entry) = classify(method) else {
        return false;
    };
    if entry.class != MethodClass::NeedsNetwork {
        return false;
    }
    match entry.network {
        NetworkCondition::Always => true,
        NetworkCondition::AuthorityFromNode => {
            params.get("from_node").and_then(serde_json::Value::as_bool).unwrap_or(false)
        }
        NetworkCondition::RelaySelected if method == "object.put.finish" => {
            spool_has_relay.unwrap_or(false) || account_has_relay
        }
        NetworkCondition::RelaySelected => {
            params.get("relay_endpoint").is_some_and(serde_json::Value::is_string)
                || account_has_relay
        }
    }
}

pub(super) fn account_requires_network(
    request: &crate::LocalBusFrame,
    account: &super::state::LocalBusAccountState,
) -> bool {
    if request.method == "attachment.enable" && account.client.attachment_plane.is_some() {
        return false;
    }
    let spool = request
        .body
        .get("operation_id")
        .and_then(serde_json::Value::as_str)
        .and_then(|id| account.object_put_spools.get(id))
        .map(|spool| spool.relay_endpoint.is_some());
    requires_network(
        &request.method,
        &request.body,
        account.client.node_relay_options.is_some(),
        spool,
    )
}

/// Local lookup and erasure checks precede this shared relay boundary for `LocalFirst` methods.
pub(super) fn require_local_first_relay(
    method: &str,
    account: &super::state::LocalBusAccountState,
) -> Result<(), crate::SdkError> {
    if classify(method).is_none_or(|entry| entry.class != MethodClass::LocalFirst) {
        return Err(crate::SdkError::LocalBus(
            "relay boundary requires a LocalFirst method".into(),
        ));
    }
    let connection = account.connection.as_ref().ok_or(crate::SdkError::NetworkingPending)?;
    if connection.snapshot().state != super::connection_manager::NetworkingState::Live
        || connection.retirement_requested()
    {
        return Err(connection.pending());
    }
    Ok(())
}

#[cfg(test)]
mod pairing_tests {
    use super::*;
    #[test]
    fn pairing_status_uses_coordinator_without_ordinary_network() -> Result<(), &'static str> {
        for name in ["device.pair.compare", "device.pair.status", "device.transfer.status"] {
            let method = classify(name).ok_or("missing pairing status route")?;
            assert_eq!(
                method.route,
                MethodRoute::Actor,
                "test: pairing status bypassed its coordinator actor"
            );
            assert_eq!(
                method.class,
                MethodClass::LocalRead,
                "test: status was classified as a mutation"
            );
            assert!(
                !requires_network(name, &serde_json::json!({}), true, None),
                "test: pairing status opened an ordinary gateway session"
            );
        }
        for name in [
            "device.pair.begin",
            "device.pair.join",
            "device.pair.join_qr.accept",
            "device.pair.approve",
            "device.pair.confirm",
            "device.pair.cancel",
            "device.transfer.begin",
            "device.transfer.join",
            "device.transfer.confirm",
            "device.transfer.prepare",
            "device.transfer.affirm",
            "device.transfer.cancel",
            "device.transfer.tail_abandon",
        ] {
            let method = classify(name).ok_or("test: missing attended pairing action")?;
            assert_eq!(
                method.route,
                MethodRoute::Actor,
                "test: attended pairing bypassed its account actor"
            );
            assert_eq!(
                method.class,
                MethodClass::LocalMutation,
                "test: pairing action required an ordinary session before its separate proof flow"
            );
            assert!(
                !requires_network(name, &serde_json::json!({}), true, None),
                "test: pairing used the ordinary gateway connection prerequisite"
            );
        }

        Ok(())
    }
}
