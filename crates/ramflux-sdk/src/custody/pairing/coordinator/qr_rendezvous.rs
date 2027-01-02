// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Sponsor QR rendezvous validation, HPKE sealing, and relay delivery on `PairingActor::begin`.
use super::{PairingActor, wire};
use crate::SdkError;
use crate::time::now_unix_timestamp;
use ramflux_protocol::custody::pairing::local_dto::{BeginResult, Cancel};
use ramflux_protocol::custody::pairing::qr_rendezvous::{
    QrRendezvousPayload, normalize_https_origin,
};
use ramflux_protocol::custody::pairing::relay::RendezvousDeliver;

pub(super) fn parse_qr_for_begin(
    raw_qr: Option<&str>,
    home_node: Option<&(String, Option<String>)>,
) -> Result<Option<QrRendezvousPayload>, SdkError> {
    let Some(raw_qr) = raw_qr else {
        return Ok(None);
    };
    let qr = QrRendezvousPayload::parse_qr(raw_qr).map_err(|e| wire(&e))?;
    let now = u64::try_from(now_unix_timestamp().max(0)).unwrap_or(0);
    if now >= qr.exp {
        return Err(SdkError::PairingCode("Expired"));
    }
    if let Some((expected_nk, expected_origin)) = home_node {
        if qr.nk != *expected_nk {
            return Err(SdkError::PairingCode("NodeMismatch"));
        }
        if let Some(orig) = expected_origin
            && let Ok(norm) = normalize_https_origin(orig)
            && qr.o != norm
        {
            return Err(SdkError::PairingCode("NodeMismatch"));
        }
    }
    Ok(Some(qr))
}

impl PairingActor {
    pub(super) async fn deliver_qr_on_begin(
        &mut self,
        qr: QrRendezvousPayload,
        result: &BeginResult,
    ) -> Result<(), SdkError> {
        let delivery = async {
            let invite_body = &result.invite_token.invitation.body;
            if qr.nk != invite_body.node_key {
                return Err(SdkError::PairingCode("NodeMismatch"));
            }
            if self.home_node.is_none()
                && !normalize_https_origin(&invite_body.public_origin)
                    .is_ok_and(|orig| orig == qr.o)
            {
                return Err(SdkError::PairingCode("NodeMismatch"));
            }
            let sealed_invite = ramflux_crypto::pairing_rendezvous::seal_invite_token(
                &result.invite_token,
                &qr.jpk,
                &qr.rid,
                &qr.nk,
                &qr.o,
                qr.exp,
            )?;
            self.transport
                .rendezvous_deliver(
                    qr.o.clone(),
                    RendezvousDeliver {
                        schema: "ramflux.pairing.RendezvousDeliver.v2".into(),
                        version: 2,
                        rendezvous_id: qr.rid,
                        expires_at: qr.exp,
                        node_origin: qr.o,
                        sealed_invite,
                    },
                )
                .await?;
            Ok(())
        }
        .await;
        if let Err(error) = delivery {
            let _ = Box::pin(self.cancel(&Cancel {
                schema: "ramflux.pairing.Cancel.v2".into(),
                version: 2,
                operation_id: result.operation_id.clone(),
                generation: result.generation,
            }))
            .await;
            self.ceremony = None;
            return Err(error);
        }
        Ok(())
    }
}
