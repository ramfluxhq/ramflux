// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

#![cfg(test)]

//! Late siblings reject pre-Add ciphertext and import independently verified history.
use super::*;
use crate::client::routed::SendMaterial;
use prost::Message as _;
use ramflux_protocol::message as g;

impl Fixture {
    pub(crate) async fn restart_authored_source(&mut self) -> TestResult {
        let account = self.client.account_db()?.local_account_id.clone();
        drop(std::mem::replace(&mut self.client, RamfluxClient::new()));
        self.client.open_account_index(&self.root.0)?;
        self.client.unlock_account(&account, b"native fixture data passphrase")?;
        self.client.initialize_born_v3_branch(&self.config.device_id, self.vault.clone()).await?;
        self.config = self.config.clone().with_account_identity(&self.client)?;
        self.config.device_branch = Some(std::sync::Arc::new(
            self.client.device_branch.as_ref().ok_or("reopened branch")?.clone(),
        ));
        self.config.source_identity = Some(self.client.owned_device_identity()?);
        self.client.persist_observed_identity_directory_now(&self.manifest)?;
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn own_authored_history_stages_for_a_new_third_sibling_and_erases_cached_bytes() -> TestResult
{
    super::watchdog::within(async {
        let mut source = Fixture::new("authored-source").await?;
        let peer = Fixture::new("authored-peer").await?;
        let (conversation, owner, exact) =
            authored_original(&source, &peer, "authored before third enrollment")?;
        let captured = super::late_history::capture(&source, &peer, &conversation, &owner, &exact)?;
        let mut second = source.enroll_sibling("authored-second", "second").await?;
        let third = source.enroll_sibling("authored-third", "third").await?;
        second.manifest = source.manifest.clone();
        second.client.persist_observed_identity_directory_now(&source.manifest)?;
        source.client.stage_authored_history()?;
        let bindings = source.client.account_db()?.actor_state_keys("own-history/pending/")?;
        assert_eq!(bindings.len(), 2, "both later siblings must retain independent reservations");
        assert_eq!(
            source.client.account_db()?.actor_state_keys("own-history/staged/")?.len(),
            0,
            "an unsealed reservation must not become a cached ciphertext mapping"
        );
        source.restart_authored_source().await?;
        source.client.stage_authored_history()?;
        assert_eq!(
            source.client.account_db()?.actor_state_keys("own-history/pending/")?,
            bindings,
            "reopening the source must preserve stable per-sibling reservations"
        );
        for target in [&second, &third] {
            captured.admit_and_refuse(&source, &peer, target)?;
            assert!(
                target.client.account_db()?.message_content(&owner)?.is_none(),
                "an Add must not expose the pre-enrollment message"
            );
            assert!(
                captured.import(&source, target)?,
                "the current history importer must deliver content"
            );
            captured.assert_refused(target, &peer.client.own_account_anchor()?)?;
            assert_eq!(
                target.client.account_db()?.message_content(&owner)?,
                Some(exact.clone()),
                "history import must retain the original exact bytes"
            );
        }
        let before = third.client.generated_message_changes(&conversation, 0, 100)?.next_after;
        source.restart_authored_source().await?;
        assert!(
            !captured.import(&source, &third)?,
            "reopened-source history must not duplicate content"
        );
        assert_eq!(
            third.client.generated_message_changes(&conversation, before, 100)?.changes.len(),
            0,
            "an authenticated duplicate must not publish another message change"
        );
        let stale = source
            .client
            .prepare_authored_history(&source.config)?
            .ok_or("reserved history plan")?;
        source.client.account_db()?.delete_direct_message(
            &conversation,
            &owner,
            "local",
            "erase-authored",
        )?;
        assert!(
            source
                .client
                .seal_authored_history(
                    &crate::bus::connection_manager::SessionMetadata::sealing_config_for(
                        &source.config
                    )?,
                    stale,
                    SendMaterial { manifest: None, bundle: None },
                )?
                .is_none(),
            "erasure must retire even an already prepared delivery plan"
        );
        assert_eq!(
            source.client.account_db()?.actor_state_keys("own-history/capture/")?.len(),
            0,
            "source erasure must remove the plaintext capture"
        );
        assert_eq!(
            source.client.account_db()?.actor_state_keys("own-history/pending/")?.len(),
            0,
            "source erasure must retire all sibling reservations"
        );
        Ok(())
    })
    .await?
}

pub(super) fn authored_original(
    source: &Fixture,
    peer: &Fixture,
    text: &str,
) -> TestResult<(String, String, Vec<u8>)> {
    source.client.persist_observed_identity_directory_now(&peer.manifest)?;
    let own = source.client.own_account_anchor()?;
    let remote = peer.client.own_account_anchor()?;
    let conversation = g::dm_scope::derive(&own, &remote)?;
    source.client.establish_friend_link("authored-link", &own, &remote)?;
    source.client.receive_generated_own_contact(&authored_contact(source, peer)?)?;
    let identity = source.client.allocate_generated_identity(
        &conversation,
        crate::client::generated_identity::now_ms(),
        false,
    )?;
    let owner = ramflux_protocol::encode_base64url(&identity.id);
    let exact = RamfluxClient::encode_generated_inner(
        identity,
        &g::Content {
            value: Some(g::content::Value::Message(g::Message {
                text: text.into(),
                ..Default::default()
            })),
        },
    )?;
    Ok((conversation, owner, exact))
}

pub(super) fn capture_before_enrollment(
    source: &Fixture,
    peer: &Fixture,
    conversation: &str,
    owner: &str,
    exact: &[u8],
) -> TestResult<ramflux_protocol::Envelope> {
    source.client.account_db()?.write_transaction(|| {
        let envelope = source.seal_inner_to(peer, exact)?;
        let message = crate::GatewayDirectMessage {
            conversation_id: conversation.into(),
            message_id: owner.into(),
            envelope_id: envelope.envelope_id.clone(),
            source_principal_id: source.config.principal_id.clone(),
            sender_id: source.config.device_id.clone(),
            recipient_device_id: Some(peer.config.device_id.clone()),
            recipient_principal_commitment: Some(peer.client.own_account_anchor()?),
            target_delivery_id: peer.config.target_delivery_id.clone(),
            encrypted_body: Vec::new(),
            created_at: envelope.created_at,
            ttl: envelope.ttl,
        };
        source.client.project_authored_message(&message, exact, &[])?;
        Ok::<_, Box<dyn std::error::Error>>(envelope)
    })
}

pub(super) fn authored_contact(source: &Fixture, peer: &Fixture) -> TestResult<g::OwnContactSync> {
    let own = source.client.own_account_anchor()?;
    let remote = peer.client.own_account_anchor()?;
    let link = source
        .client
        .friend_links()?
        .into_iter()
        .find(|link| {
            (link.requester_id == own && link.target_id == remote)
                || (link.requester_id == remote && link.target_id == own)
        })
        .ok_or("test: exact native root-pair friend link")?;
    Ok(g::OwnContactSync {
        manifest: Some(g::NativeDeviceManifest::decode(
            source.client.encode_generated_task_manifest(&peer.manifest)?.as_slice(),
        )?),
        link: Some(g::FriendLinkRecord {
            link_id: link.link_id,
            requester_id: link.requester_id,
            target_id: link.target_id,
            state: link.state,
            remove_scope: link.remove_scope,
            blocked: link.blocked,
            capability_revoked_at: link.capability_revoked_at,
        }),
        ..Default::default()
    })
}
