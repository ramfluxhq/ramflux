// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![cfg(test)]

//! Real node `KeyPackage` publication and ordered cold establishment for admission fixtures.
use super::Result;
use crate::{GatewayClientFrame as Client, GatewayServerFrame as Server, RamfluxClient};
use ramflux_transport::{GatewaySessionFrameSink, GatewaySessionFrameSource, TransportError};
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
};

type Frame<'a, T> =
    Pin<Box<dyn Future<Output = std::result::Result<T, TransportError>> + Send + 'a>>;

pub(super) struct Node {
    store: Arc<ramflux_node_core::RouterRedbStore>,
    order: ramflux_node_core::DmOrderService,
    captured: Mutex<Vec<crate::GatewayInboxEntry>>,
}
impl Node {
    pub(super) fn new(store: Arc<ramflux_node_core::RouterRedbStore>) -> Self {
        Self {
            store,
            order: ramflux_node_core::DmOrderService::new(),
            captured: Mutex::new(Vec::new()),
        }
    }
    pub(super) fn answer(
        &self,
        anchor: &str,
        device: &str,
        frame: &Client,
    ) -> Result<Option<Server>> {
        let now = crate::custody::network_now()?;
        let response = match frame {
            Client::KeyPackageStatus {} => Server::KeyPackageStatus {
                response: serde_json::from_value(serde_json::to_value(
                    self.store.key_package_status(anchor, device, now)?,
                )?)?,
            },
            Client::KeyPackagePublish { request } => Server::KeyPackagePublished {
                response: serde_json::from_value(serde_json::to_value(
                    self.store.key_package_publish(
                        anchor,
                        device,
                        &serde_json::from_value(serde_json::to_value(request)?)?,
                        now,
                    )?,
                )?)?,
            },
            Client::KeyPackageFetch { anchor } => Server::KeyPackages {
                response: serde_json::from_value(serde_json::to_value(
                    self.store.key_package_fetch(anchor, now)?,
                )?)?,
            },
            Client::DmOrder { request, .. } => Server::DmOrder {
                reply: serde_json::from_value(serde_json::to_value(self.order.handle(
                    &self.store,
                    &ramflux_node_core::DmCaller { anchor, origin_node: "node", local: true },
                    &serde_json::from_value(serde_json::to_value(request)?)?,
                    now,
                )?)?)?,
            },
            _ => return Ok(None),
        };
        Ok(Some(response))
    }
    pub(super) fn engine(
        self: &Arc<Self>,
        client: &RamfluxClient,
        config: crate::GatewaySessionConfig,
    ) -> Result<crate::GatewaySessionEngine> {
        let identity = client.owned_device_identity()?;
        let anchor = identity.root_commitment().to_owned();
        let device = identity.device_id().to_owned();
        Ok(crate::GatewaySessionEngine::with_test_transport(
            config,
            Box::new(Wire { node: Arc::clone(self), anchor, device, reply: None }),
        ))
    }
    pub(super) async fn publish(
        self: &Arc<Self>,
        client: &RamfluxClient,
        config: crate::GatewaySessionConfig,
    ) -> Result {
        let runtime = crate::mls::MlsRuntime::open_for(client, &[])?;
        let mut engine = self.engine(client, config)?;
        let outcome = crate::mls::key_packages::top_up(
            &mut engine,
            runtime.mls(),
            crate::custody::network_now()?,
        )
        .await?;
        assert!(
            matches!(
                outcome,
                crate::mls::key_packages::TopUpOutcome::Published(_)
                    | crate::mls::key_packages::TopUpOutcome::Sufficient
            ),
            "native fixture packages were not published"
        );
        Ok(())
    }
    pub(super) async fn contact_entries(
        self: &Arc<Self>,
        sender: &crate::client::native_test_support::Fixture,
        target: &RamfluxClient,
        config: &crate::GatewaySessionConfig,
        manifest: &crate::prekey::SdkDeviceManifestResponse,
    ) -> Result<Vec<crate::GatewayInboxEntry>> {
        sender.client.persist_observed_identity_directory_now(manifest)?;
        self.publish(target, config.clone()).await?;
        self.publish(&sender.client, sender.config.clone()).await?;
        let scope = crate::mls::order::Scope::dm(
            &target.own_account_anchor()?,
            &sender.client.own_account_anchor()?,
        )?;
        let kv = crate::mls::SqlMlsKv::new(target.account_db()?.mls_kv());
        assert!(
            crate::mls::order::ConvStore::new(&kv).get(&scope.conversation_id)?.is_none(),
            "a cold recipient must have no group before receiving its Welcome"
        );
        // The sender's own config dials a dead address. Production `ensure_dm` fetches the peer
        // manifests over the gateway, so the sender engine reaches the fixture gateway, which
        // serves the manifests scripted by the caller.
        let mut lookup = sender.config.clone();
        lookup.gateway_addr = config.gateway_addr;
        lookup.tcp_gateway_addr = config.tcp_gateway_addr;
        lookup.server_name.clone_from(&config.server_name);
        lookup.ca_cert.clone_from(&config.ca_cert);
        lookup.transport_kind = config.transport_kind;
        lookup.timeout = config.timeout;
        lookup.quic_fallback_timeout = config.quic_fallback_timeout;
        let mut engine = self.engine(&sender.client, lookup)?;
        crate::bus::dispatch::conversation_security::ensure_dm(
            &sender.client,
            &mut engine,
            &target.own_account_anchor()?,
            "cold-contact-fixture",
        )
        .await?;
        let mut entries = self.take_entries()?;
        assert_eq!(entries.len(), 1, "real cold establishment must submit one Welcome");
        assert!(
            crate::bus::dispatch::conversation_security::stranger_welcome_bytes(
                &entries[0].envelope.encrypted_payload
            )
            .is_some(),
            "the first captured entry must be the actual Welcome"
        );
        let mut contact =
            crate::client::contact_requests::native_tests::request_entry(sender, manifest)
                .await
                .map_err(|error| error.to_string())?;
        contact.inbox_seq = 2;
        entries.push(contact);
        assert!(
            crate::mls::order::ConvStore::new(&kv).get(&scope.conversation_id)?.is_none(),
            "publishing packages must not install the recipient's group"
        );
        Ok(entries)
    }
    pub(super) fn take_entries(&self) -> Result<Vec<crate::GatewayInboxEntry>> {
        Ok(std::mem::take(&mut *self.captured.lock().map_err(|_| "MLS inbox lock")?))
    }
}
struct Wire {
    node: Arc<Node>,
    anchor: String,
    device: String,
    reply: Option<Server>,
}
impl GatewaySessionFrameSink for Wire {
    fn send_frame<'a>(&'a mut self, bytes: &'a [u8]) -> Frame<'a, ()> {
        Box::pin(async move {
            let work = || -> Result<Server> {
                if bytes.len() > ramflux_transport::MAX_GATEWAY_FRAME_BYTES {
                    return Err("fixture frame too large".into());
                }
                let frame: Client = serde_json::from_slice(bytes)?;
                if let Some(response) = self.node.answer(&self.anchor, &self.device, &frame)? {
                    return Ok(response);
                }
                let Client::Submit { submit } = frame else {
                    return Err("unexpected MLS fixture frame".into());
                };
                ramflux_node_core::check_entry_bound(&submit.envelope)?;
                let mut entries = self.node.captured.lock().map_err(|_| "MLS inbox lock")?;
                if entries.len() >= 16 {
                    return Err("fixture inbox capacity".into());
                }
                let entry = crate::GatewayInboxEntry {
                    forwarded: false,
                    inbox_seq: u64::try_from(entries.len())? + 1,
                    target_delivery_id: submit.envelope.target_delivery_id.clone(),
                    envelope: submit.envelope,
                };
                entries.push(entry.clone());
                Ok(Server::Deliver { entry })
            };
            self.reply = Some(work().map_err(|error| TransportError::Quic(error.to_string()))?);
            Ok(())
        })
    }
    fn finish(&mut self) -> std::result::Result<(), TransportError> {
        Ok(())
    }
}
impl GatewaySessionFrameSource for Wire {
    fn recv_frame(&mut self) -> Frame<'_, Vec<u8>> {
        Box::pin(async move {
            let reply = self
                .reply
                .take()
                .ok_or_else(|| TransportError::Quic("missing MLS fixture response".into()))?;
            serde_json::to_vec(&reply).map_err(|error| TransportError::Quic(error.to_string()))
        })
    }
    fn recv_idle_frame(&mut self) -> Frame<'_, Vec<u8>> {
        Box::pin(std::future::pending())
    }
}
