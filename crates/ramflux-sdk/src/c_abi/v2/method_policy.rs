// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Explicit buffer-handling policy. No fallback classification: new operations need a reviewed row.
//! Secret flags are conservative; capability is a discovery namespace, never an authorization grant.

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyExport {
    Ordinary,
    RequiresPermission,
}

pub(super) struct MethodPolicy {
    pub name: &'static str,
    pub capability: &'static str,
    pub secret_input: bool,
    pub secret_output: bool,
    pub show_once: bool,
    pub key_export: KeyExport,
}

macro_rules! policies {
    ($($name:literal => ($capability:literal, $input:literal, $output:literal, $once:literal, $export:literal)),* $(,)?) => {
        pub(super) const METHOD_POLICIES: &[MethodPolicy] = &[
            $(MethodPolicy { name: $name, capability: $capability, secret_input: $input,
                secret_output: $output, show_once: $once, key_export: if $export { KeyExport::RequiresPermission } else { KeyExport::Ordinary } },)*
        ];
    };
}

policies! {
    "a2i.acknowledge" => ("a2i", true, true, false, false),
    "a2i.append" => ("a2i", true, true, false, false),
    "a2i.list" => ("a2i", false, true, false, false),
    "a2i.list_pending" => ("a2i", false, true, false, false),
    "account.app_lock.configure" => ("account", false, false, false, false),
    "account.app_lock.lifecycle" => ("account", false, false, false, false),
    "account.app_lock.lock" => ("account", false, false, false, false),
    "account.app_lock.state" => ("account", false, false, false, false),
    "account.backup.cancel" => ("account", true, false, false, false),
    "account.backup.create" => ("account", true, false, false, false),
    "account.backup.jobs" => ("account", true, false, false, false),
    "conversation.start" => ("conversation", true, true, false, false),
    "contact.requests.reply" => ("contact", true, true, false, false),
    "account.reach.get" => ("account", false, true, false, false),
    "account.reach.set" => ("account", true, true, false, false),
    "account.config.get" => ("account", false, true, false, false),
    "account.config.set" => ("account", true, true, false, false),
    "account.create" => ("account", true, true, false, false),
    "account.create.begin" => ("account", true, true, false, false),
    "account.create.cancel" => ("account", false, false, false, false),
    "account.create.confirm" => ("account", true, true, false, false),
    "account.create.hidden_challenge" => ("account", false, true, false, false),
    "account.create.show_once" => ("account", false, true, true, true),
    "account.custody.begin" => ("account", true, true, false, false),
    "account.custody.cancel" => ("account", false, false, false, false),
    "account.custody.confirm" => ("account", true, true, false, false),
    "account.custody.hidden_challenge" => ("account", false, true, false, false),
    "account.custody.show_once" => ("account", false, true, true, true),
    "account.delete" => ("account", true, true, false, false),
    "account.delete_with_recovery" => ("account", true, true, false, false),
    "account.export_agent_credentials" => ("account", true, true, false, true),
    "account.list" => ("account", false, true, false, false),
    "account.lock" => ("account", true, true, false, false),
    "account.passphrase.rotate" => ("account", true, true, false, false),
    "account.presence.note" => ("account", false, false, false, false),
    "account.recover.begin" => ("account", true, true, false, false),
    "account.recover.cancel" => ("account", false, false, false, false),
    "account.recover.confirm" => ("account", true, true, false, false),
    "account.remove_local" => ("account", true, false, false, false),
    "account.restore.install" => ("account", true, false, false, false),
    "account.restore.verify" => ("account", true, false, false, false),
    "account.sign_out" => ("account", true, true, false, false),
    "account.status" => ("account", false, true, false, false),
    "account.switch" => ("account", true, true, false, false),
    "account.unlock" => ("account", true, true, false, false),
    "agent.access.set" => ("agent", false, false, false, false),
    "agent.approval.decide" => ("agent", false, false, false, false),
    "agent.approval.list" => ("agent", false, false, false, false),
    "agent.approval.publish" => ("agent", false, false, false, false),
    "agent.catalog" => ("agent", false, false, false, false),
    "agent.job.list" => ("agent", false, false, false, false),
    "agent.job.pause" => ("agent", false, false, false, false),
    "agent.job.remove" => ("agent", false, false, false, false),
    "agent.job.resume" => ("agent", false, false, false, false),
    "agent.job.session" => ("agent", false, false, false, false),
    "agent.job.sessions" => ("agent", false, false, false, false),
    "agent.progress" => ("agent", false, false, false, false),
    "agent.turn.stop" => ("agent", false, false, false, false),
    "agent.create" => ("agent", false, false, false, true),
    "agent.creation.decide" => ("agent", false, false, false, true),
    "agent.group.join" => ("agent", true, true, false, false),
    "agent.group.leave" => ("agent", true, true, false, false),
    "agent.get" => ("agent", false, false, false, false),
    "agent.host.manage" => ("agent", false, false, false, false),
    "aura.host.manage" => ("aura", false, false, false, false),
    "agent.list" => ("agent", false, false, false, false),
    "agent.operation.get" => ("agent", false, false, false, false),
    "agent.pause" => ("agent", false, false, false, false),
    "agent.resume" => ("agent", false, false, false, false),
    "agent.update" => ("agent", false, false, false, false),
    "agent.persona.edit" => ("agent", false, false, false, false),
    "agent.delete" => ("agent", false, false, false, false),
    "agent.retire" => ("agent", false, false, false, false),
    "agent.watch" => ("agent", false, false, false, false),
    "attachment.enable" => ("account", true, true, false, false),
    "attachment.import.begin" => ("account", true, true, false, false),
    "attachment.import.cancel" => ("account", true, true, false, false),
    "attachment.import.export" => ("account", true, true, false, false),
    "attachment.import.finish" => ("account", true, true, false, false),
    "attachment.import.read" => ("account", true, true, false, false),
    "attachment.import.status" => ("account", false, true, false, false),
    "attachment.limits" => ("account", false, false, false, false),
    "attachment.prepare.begin" => ("account", true, true, false, false),
    "attachment.prepare.cancel" => ("account", true, true, false, false),
    "attachment.prepare.chunk" => ("account", true, true, false, false),
    "attachment.prepare.finish" => ("account", true, true, false, false),
    "attachment.prepare.renew" => ("account", true, true, false, false),
    "attachment.prepare.status" => ("account", false, true, false, false),
    "attachment.revoke" => ("account", true, true, false, false),
    "attachment.transfer.list" => ("account", false, false, false, false),
    "attachment.transfer.pause" => ("account", false, false, false, false),
    "attachment.transfer.resume" => ("account", false, false, false, false),
    "bot.install" => ("bot", true, true, false, false),
    "bot.list" => ("bot", false, true, false, false),
    "bot.revoke" => ("bot", true, true, false, false),
    "bot.trust.add" => ("bot", true, true, false, false),
    "bus.subscribe" => ("bus", false, false, false, false),
    "call.answer" => ("call", true, true, false, false),
    "call.hangup" => ("call", true, true, false, false),
    "call.invite" => ("call", true, true, false, false),
    "call.list" => ("call", false, true, false, false),
    "call.media.audio_active" => ("call", true, true, false, false),
    "call.media.audio_route" => ("call", true, true, false, false),
    "call.media.close" => ("call", true, true, false, false),
    "call.media.open" => ("call", true, true, false, false),
    "call.media.set_muted" => ("call", true, true, false, false),
    "call.media.set_translation" => ("call", true, true, false, false),
    "call.media.set_video" => ("call", true, true, false, false),
    "call.media.status" => ("call", true, true, false, false),

    "call.reject" => ("call", true, true, false, false),
    "call.settings.get" => ("call", false, true, false, false),
    "call.settings.set" => ("call", true, true, false, false),

    "call.transport.close" => ("call", true, false, false, false),


    "call.transport.push_frame" => ("call", true, true, false, false),
    "call.transport.push_pcm" => ("call", true, true, false, false),
    "call.transport.status" => ("call", false, true, false, false),
    "call.transport.take_pcm" => ("call", false, true, false, false),
    "call.transport.video_submit" => ("call", true, false, false, false),
    "call.transport.video_take" => ("call", false, true, false, false),
    "call.transport.video_status" => ("call", false, false, false, false),
    "card.session.dispose" => ("card", false, true, false, false),
    "card.session.event" => ("card", true, true, false, false),
    "card.session.open" => ("card", false, true, false, false),
    "card.session.present" => ("card", false, true, false, false),
    "card.session.resume" => ("card", false, true, false, false),
    "card.session.slot" => ("card", true, true, false, false),
    "card.session.submit" => ("card", true, true, false, false),
    "card.session.suspend" => ("card", false, true, false, false),
    "card.session.update" => ("card", false, true, false, false),
    "contact.accept" => ("contact", true, true, false, false),
    "contact.add" => ("contact", true, true, false, false),
    "contact.block" => ("contact", true, true, false, false),
    "contact.card.export" => ("contact", true, true, false, false),
    "contact.card.import" => ("contact", true, true, false, false),
    "contact.decline" => ("contact", true, true, false, false),
    "contact.list" => ("contact", false, true, false, false),
    "contact.reject" => ("contact", true, true, false, false),
    "contact.rejected" => ("contact", false, true, false, false),
    "contact.remove" => ("contact", true, true, false, false),
    "contact.request" => ("contact", true, true, false, false),
    "contact.requests.decline" => ("contact", true, true, false, false),
    "contact.requests.list" => ("contact", false, true, false, false),
    "contact.requests.policy.get" => ("contact", false, true, false, false),
    "contact.requests.policy.set" => ("contact", true, true, false, false),
    "contact.safety_number" => ("contact", true, true, false, false),
    "contact.unblock" => ("contact", true, true, false, false),
    "contact.verification.status" => ("contact", false, true, false, false),
    "conversation.security" => ("conversation", false, true, false, false),
    "contact.verify" => ("contact.verify.cas", true, true, false, false),
    "conversation.archive" => ("conversation", true, true, false, false),
    "conversation.directory" => ("conversation", false, true, false, false),
    "conversation.disappearing.expire" => ("conversation", true, true, false, false),
    "conversation.disappearing.set" => ("conversation", true, true, false, false),
    "conversation.dm.id" => ("conversation", false, true, false, false),
    "conversation.hide" => ("conversation", true, true, false, false),
    "conversation.list" => ("conversation", false, true, false, false),
    "conversation.mute" => ("conversation", true, true, false, false),
    "conversation.notepad.get" => ("conversation", false, true, false, false),
    "conversation.pin" => ("conversation", true, true, false, false),
    "conversation.purge" => ("conversation", true, true, false, false),
    "conversation.save_to_notepad" => ("conversation", true, true, false, false),
    "conversation.transcribe_voice" => ("conversation", true, true, false, false),
    "daemon.status" => ("daemon", false, false, false, false),
    "daemon.stop" => ("daemon", true, false, false, false),
    "diag.residue" => ("diag", true, false, false, false),
    "diag.export" => ("diag", true, false, false, false),
    "diag.snapshot" => ("diag", true, false, false, false),
    "device.activity.report" => ("device", true, true, false, false),
    "device.list" => ("device", false, true, false, false),
    "device.notifications.cleared" => ("device", true, true, false, false),
    "device.pair.approve" => ("device", true, true, false, false),
    "device.pair.begin" => ("device", true, true, false, false),
    "device.pair.cancel" => ("device", true, true, false, false),
    "device.pair.compare" => ("device", false, true, false, false),
    "device.pair.confirm" => ("device", true, true, false, false),
    "device.pair.join" => ("device", true, true, false, false),
    "device.pair.join_qr" => ("device", true, true, false, false),
    "device.pair.join_qr.accept" => ("device", true, true, false, false),
    "device.pair.join_qr.cancel" => ("device", true, true, false, false),
    "device.pair.join_qr.status" => ("device", false, true, false, false),
    "device.pair.status" => ("device", false, true, false, false),
    "device.push_policy.set" => ("device", true, true, false, false),
    "device.push_route.set" => ("device", true, true, false, false),
    "device.push_route.test" => ("device", true, true, false, false),
    "push.keyset.get" => ("push", false, true, false, false),
    "device.refresh" => ("device", true, true, false, false),
    "device.rename" => ("device", true, true, false, false),
    "device.revoke" => ("device", true, true, false, false),
    "device.sync.export" => ("device", true, true, false, true),
    "device.transfer.affirm" => ("device", true, true, false, false),
    "device.transfer.begin" => ("device", true, true, false, false),
    "device.transfer.cancel" => ("device", true, true, false, false),
    "device.transfer.confirm" => ("device", true, true, false, false),
    "device.transfer.join" => ("device", true, true, false, false),
    "device.transfer.prepare" => ("device", true, true, false, false),
    "device.transfer.status" => ("device", false, true, false, false),
    "device.transfer.tail_abandon" => ("device", true, true, false, false),
    "device.unlink_self" => ("device", true, true, false, false),
    "grant.approve" => ("grant", true, true, false, false),
    "grant.create_standing_approval" => ("grant", true, true, false, false),
    "grant.deny" => ("grant", true, true, false, false),
    "grant.list" => ("grant", false, true, false, false),
    "grant.list_standing_approvals" => ("grant", false, true, false, false),
    "grant.request" => ("grant", true, true, false, false),
    "grant.revoke" => ("grant", true, true, false, false),
    "grant.revoke_standing_approval" => ("grant", true, true, false, false),
    "group.archive" => ("group", true, true, false, false),
    "group.bans.list" => ("group", false, true, false, false),
    "group.catch_up" => ("group", true, true, false, false),
    "group.create" => ("group", true, true, false, false),
    "group.hide" => ("group", true, true, false, false),
    "group.history" => ("group", false, true, false, false),
    "group.avatar.get" => ("group", false, true, false, false),
    "group.avatar.set" => ("group", true, true, false, false),
    "group.avatar.clear" => ("group", true, true, false, false),
    "group.info" => ("group", false, true, false, false),
    "group.invite.create" => ("group", true, true, false, false),
    "group.invite.list" => ("group", false, true, false, false),
    "group.invite.revoke" => ("group", true, true, false, false),
    "group.join" => ("group", true, true, false, false),
    "group.join.pending" => ("group", false, true, false, false),
    "group.join.cancel" => ("group", true, true, false, false),
    "group.leave" => ("group", true, true, false, false),
    "group.list" => ("group", false, true, false, false),
    "group.mark_read" => ("group", true, true, false, false),
    "group.voice_played" => ("group", true, true, false, false),
    "group.member.ban" => ("group", true, true, false, false),
    "group.member.remove" => ("group", true, true, false, false),
    "group.member.unban" => ("group", true, true, false, false),
    "group.members" => ("group", false, true, false, false),
    "group.message.delete" => ("group", true, true, false, false),
    "group.message.edit" => ("group", true, true, false, false),
    "group.message.react" => ("group", true, true, false, false),
    "group.pin" => ("group", true, true, false, false),
    "group.purge" => ("group", true, true, false, false),
    "group.refresh" => ("group", false, true, false, false),
    "group.requests.approve" => ("group", true, true, false, false),
    "group.requests.decline" => ("group", true, true, false, false),
    "group.requests.list" => ("group", false, true, false, false),
    "group.role.set" => ("group", true, true, false, false),
    "group.owner.transfer" => ("group", true, true, false, false),
    "group.dissolve" => ("group", true, true, false, false),
    "group.send" => ("group", true, true, false, false),
    "group.settings.set" => ("group", true, true, false, false),
    "group.void" => ("group", true, true, false, false),
    "identity.directory" => ("identity", false, true, false, false),
    "mcp.approval.denied" => ("mcp", true, true, false, false),
    "mcp.approval.granted" => ("mcp", true, true, false, false),
    "mcp.approval.list" => ("mcp", false, true, false, false),
    "mcp.audit.list" => ("mcp", false, true, false, false),
    "mcp.server.add" => ("mcp", true, true, false, false),
    "mcp.server.list" => ("mcp", false, true, false, false),
    "mcp.server.refresh" => ("mcp", false, true, false, false),
    "mcp.tool.list" => ("mcp", false, true, false, false),
    "mcp.tool.started" => ("mcp", true, true, false, false),
    "message.ack" => ("message", true, true, false, false),
    "message.focus" => ("message", true, true, false, false),
    "message.delete" => ("message", true, true, false, false),
    "message.franking_evidence" => ("message", false, true, false, false),
    "message.read" => ("message", false, true, false, false),
    "message.receipt.delivered" => ("message", true, true, false, false),
    "message.receipt.read" => ("message", true, true, false, false),
    "message.voice_played" => ("message", true, true, false, false),
    "message.receive" => ("message", true, true, false, false),
    "message.submit" => ("raw_message", true, true, false, false),
    "conversation.send" => ("conversation", true, true, false, false),
    "contact.trust.accept_change" => ("contact", true, true, false, false),
    "conversation.send.pending" => ("conversation", false, true, false, false),
    "conversation.send.status" => ("conversation", false, true, false, false),
    // Body requires `expected_revision` (the observed base). The bus refuses a missing base.
    "conversation.edit" => ("conversation", true, true, false, false),
    "conversation.react" => ("conversation", true, true, false, false),
    "conversation.reply" => ("conversation", true, true, false, false),
    "conversation.delete" => ("conversation", true, true, false, false),
    "network.changed" => ("bus", false, false, false, false),
    "node.add" => ("node", false, false, false, false),
    "node.confirm" => ("node", false, false, false, false),
    "node.list" => ("node", false, false, false, false),
    "node.probe" => ("node", false, false, false, false),
    "node.remove" => ("node", false, false, false, false),
    "node.set_default" => ("node", false, false, false, false),
    "node.set_enabled" => ("node", false, false, false, false),
    "notification.items" => ("notification", false, false, false, false),
    "object.delete" => ("object", true, true, false, false),
    "object.directory" => ("object", false, true, false, false),
    "object.fetch" => ("object", true, true, false, false),
    "object.get" => ("object", true, true, false, false),
    "object.get.begin" => ("object", true, true, false, false),
    "object.get.finish" => ("object", true, true, false, false),
    "object.get.read" => ("object", true, true, false, false),
    "object.get.status" => ("object", false, true, false, false),
    "object.import" => ("object", true, true, false, false),
    "object.list" => ("object", false, true, false, false),
    "object.put" => ("object", true, true, false, false),
    "object.put.begin" => ("object", true, true, false, false),
    "object.put.chunk" => ("object", true, true, false, false),
    "object.put.finish" => ("object", true, true, false, false),
    "object.put.status" => ("object", false, true, false, false),
    "object.revoke" => ("object", true, true, false, false),
    "object.share" => ("object", true, true, false, false),
    "object.transfer.resume" => ("object", true, true, false, false),
    "object.transfer.status" => ("object", false, true, false, false),
    "search.cancel" => ("search", true, true, false, false),
    "search.cursor.close" => ("search", true, true, false, false),
    "search.index.rebuild" => ("search", true, true, false, false),
    "search.index.rebuild.cancel" => ("search", true, true, false, false),
    "search.index.status" => ("search", true, true, false, false),
    "search.query" => ("search", true, true, false, false),
    "stream.read" => ("stream", false, true, false, false),
    "subscription.close" => ("subscription", false, false, false, false),
    "subscription.open" => ("subscription", false, false, false, false),
    "surface.action" => ("surface", true, true, false, false),
    "surface.get" => ("surface", false, true, false, false),
    "surface.list" => ("surface", false, true, false, false),
    "surface.request_resync" => ("surface", true, true, false, false),
    "surface.resync" => ("surface", true, true, false, false),
    "surface.send" => ("surface", true, true, false, false),
    "sync.status.get" => ("sync", false, true, false, false),
    "task.accept" => ("task", true, true, false, false),
    "task.cancel" => ("task", true, true, false, false),
    "task.decision.prove" => ("task", true, true, false, false),
    "task.decline" => ("task", true, true, false, false),
    "task.get" => ("task", false, true, false, false),
    "task.list" => ("task", false, true, false, false),
    "task.propose" => ("task", true, true, false, false),
    "task.resolve" => ("task", true, true, false, false),
    "task.start" => ("task", true, true, false, false),
    "task.update" => ("task", true, true, false, false),
    "username.mutate" => ("username", true, true, false, false),
    "username.status" => ("username", false, true, false, false),
    "username.resolve" => ("username", false, true, false, false),
    "username.contact.add" => ("username", true, true, false, false),
    "voice.asr_models.clear" => ("voice", false, false, false, false),
    "voice.asr_models.status" => ("voice", false, false, false, false),
    "profile.update" => ("profile", true, true, false, false),
    "profile.avatar.set" => ("profile", true, false, false, false),
    "profile.avatar.remove" => ("profile", false, false, false, false),
    "profile.avatar.get" => ("profile", false, true, false, false),
    "contact.avatar.get" => ("contact", false, true, false, false),
}

// Daemon shutdown stays unavailable over C-ABI. Local search, username methods,
// and the profile alias are executable. The master phrase is not a bus field.
pub(super) const DENIED_METHODS: &[&str] = &["daemon.stop"];

pub(super) fn requires_key_export(name: &str) -> bool {
    METHOD_POLICIES
        .iter()
        .find(|row| row.name == name)
        .is_none_or(|row| row.key_export == KeyExport::RequiresPermission)
}

pub(super) fn allowed(name: &str) -> bool {
    !DENIED_METHODS.contains(&name)
        && !name.contains("itest")
        && !name.starts_with("debug.")
        && METHOD_POLICIES.iter().any(|row| row.name == name)
}

pub(super) const CONTACT_VERIFY_CAS_CONTRACT: &str = "CONTACT-VERIFY-CAS-01";
pub(super) const CONTACT_VERIFY_CAS_CAPABILITY: &str = "contact.verify.cas";
pub(super) const CONTACT_VERIFY_CAS_REQUEST_TYPE: &str =
    "ramflux.message.v1.ContactSafetyVerifyRequest";
pub(super) const CONTACT_VERIFY_CAS_RESPONSE_TYPE: &str =
    "ramflux.message.v1.ContactSafetyVerifyResult";
/// blake3 of the generated message descriptor set.
pub(super) const CONTACT_VERIFY_CAS_DESCRIPTOR: &str =
    "259d7ae9b7a927f3d4ca1c200a23b275cdc8eb913ba7f17e5fff6bf3cfefe622";
/// Immutable product commit whose tree contains this CAS policy and descriptor.
pub(super) const CONTACT_VERIFY_CAS_PRODUCT_PIN: &str = "6ad6dc634d80910de62657e0d9a160b8782e2af8";

pub(super) fn loaded_cas_descriptor_matches(descriptor_hex: &str) -> bool {
    let mut rows = METHOD_POLICIES.iter().filter(|row| row.name == "contact.verify");
    let Some(row) = rows.next() else {
        return false;
    };
    if rows.next().is_some() {
        return false;
    }
    allowed("contact.verify")
        && row.capability == CONTACT_VERIFY_CAS_CAPABILITY
        && descriptor_hex == CONTACT_VERIFY_CAS_DESCRIPTOR
        && CONTACT_VERIFY_CAS_CONTRACT == "CONTACT-VERIFY-CAS-01"
        && CONTACT_VERIFY_CAS_REQUEST_TYPE == "ramflux.message.v1.ContactSafetyVerifyRequest"
        && CONTACT_VERIFY_CAS_RESPONSE_TYPE == "ramflux.message.v1.ContactSafetyVerifyResult"
        && CONTACT_VERIFY_CAS_PRODUCT_PIN == "6ad6dc634d80910de62657e0d9a160b8782e2af8"
}

#[cfg(test)]
pub(super) fn contact_verify_cas_inventory_admits(inventory: &serde_json::Value) -> bool {
    let Some(methods) = inventory
        .get("method_policy")
        .and_then(|policy| policy.get("methods"))
        .and_then(serde_json::Value::as_array)
    else {
        return false;
    };
    let rows = methods
        .iter()
        .filter(|row| row.get("name").and_then(serde_json::Value::as_str) == Some("contact.verify"))
        .collect::<Vec<_>>();
    let Some(row) = rows.first().filter(|_| rows.len() == 1) else {
        return false;
    };
    row.get("bridge_allowed").and_then(serde_json::Value::as_bool) == Some(true)
        && row.get("capability").and_then(serde_json::Value::as_str)
            == Some(CONTACT_VERIFY_CAS_CAPABILITY)
        && row.get("cas_capability").is_none()
        && row.get("contract").and_then(serde_json::Value::as_str)
            == Some(CONTACT_VERIFY_CAS_CONTRACT)
        && row.get("request_type").and_then(serde_json::Value::as_str)
            == Some(CONTACT_VERIFY_CAS_REQUEST_TYPE)
        && row.get("response_type").and_then(serde_json::Value::as_str)
            == Some(CONTACT_VERIFY_CAS_RESPONSE_TYPE)
        && row.get("message_descriptor_blake3").and_then(serde_json::Value::as_str)
            == Some(CONTACT_VERIFY_CAS_DESCRIPTOR)
        && row.get("product_pin").and_then(serde_json::Value::as_str)
            == Some(CONTACT_VERIFY_CAS_PRODUCT_PIN)
}

fn method_value(policy: &MethodPolicy) -> serde_json::Value {
    let mut value = serde_json::json!({
        "name":policy.name,"capability":policy.capability,"bridge_allowed":allowed(policy.name),
        "secret_input":policy.secret_input,"secret_output":policy.secret_output,
        "show_once":policy.show_once,"key_export":requires_key_export(policy.name),
    });
    if policy.name == "contact.verify"
        && let Some(object) = value.as_object_mut()
    {
        object.insert("contract".to_owned(), serde_json::json!(CONTACT_VERIFY_CAS_CONTRACT));
        object
            .insert("request_type".to_owned(), serde_json::json!(CONTACT_VERIFY_CAS_REQUEST_TYPE));
        object.insert(
            "response_type".to_owned(),
            serde_json::json!(CONTACT_VERIFY_CAS_RESPONSE_TYPE),
        );
        object.insert(
            "message_descriptor_blake3".to_owned(),
            serde_json::json!(CONTACT_VERIFY_CAS_DESCRIPTOR),
        );
        object.insert("product_pin".to_owned(), serde_json::json!(CONTACT_VERIFY_CAS_PRODUCT_PIN));
    }
    value
}

pub(super) fn manifest() -> serde_json::Value {
    // The build script compiles this file alone. Keep the execute predicate
    // referenced here so that isolated compile still type-checks it.
    let _ = loaded_cas_descriptor_matches(CONTACT_VERIFY_CAS_DESCRIPTOR);
    let methods = METHOD_POLICIES.iter().map(method_value).collect::<Vec<_>>();
    serde_json::json!({"abi_major":2,"policy_version":2,"methods":methods,"events":events()})
}

/// Typed native event extensions; other existing stream topics retain their contracts.
pub(super) fn events() -> serde_json::Value {
    serde_json::json!([
        {
            "name": "prx.history.erase.changed",
            "fields": {
                "conversation_id": "string",
                "agent_id": "string|null",
                "attempt": "u8:1..8",
                "state": "in_progress|completed|failed_final"
            },
            "agent_id_namespace": "prx_target",
            "delivery": "account_journal",
            "states": ["in_progress", "completed", "failed_final"]
        }
    ])
}
