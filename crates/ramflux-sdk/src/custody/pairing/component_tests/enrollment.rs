// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Shared attended enrollment through actual native and relay owners.
use super::*;
async fn exchange(rig: &mut Rig) -> Result<(String, String), SdkError> {
    rig.clock.advance_ms(1001);
    let a = phase(rig.primary.sync_relay().await?)?;
    rig.clock.advance_ms(1001);
    let b = phase(rig.secondary.sync_relay().await?)?;
    Ok((a, b))
}
pub(super) async fn enroll(rig: &mut Rig) -> TestResult {
    let begun = rig
        .primary
        .begin(Begin {
            schema: "ramflux.pairing.Begin.v2".into(),
            version: 2,
            capabilities: vec!["group".into(), "message".into(), "register".into(), "sync".into()],
            lease_not_before: rig.now,
            lease_expires_at: rig.now + 604_800,
            display_name: "Source phone".into(),

            device_label: None,
            platform: None,
            rendezvous_qr: None,
        })
        .await?;
    let Outcome::Begin { value } = begun.outcome else {
        return Err("test: enrollment invitation".into());
    };
    rig.secondary
        .join(Join {
            schema: "ramflux.pairing.Join.v2".into(),
            version: 2,
            token: value.invite_token,
            display_name: "Linked phone".into(),

            device_label: None,
            platform: None,
        })
        .await?;
    for _ in 0..24 {
        exchange(rig).await?;
        if rig.primary.displayed_transcript().is_ok()
            && rig.secondary.displayed_transcript().is_ok()
        {
            break;
        }
    }
    let th = rig.primary.displayed_transcript()?;
    assert_eq!(th, rig.secondary.displayed_transcript()?, "test: enrollment SAS mismatch");
    for actor in [&mut rig.primary, &mut rig.secondary] {
        rig.clock.advance_ms(1001);
        actor
            .confirm(&Confirm {
                schema: "ramflux.pairing.Confirm.v2".into(),
                version: 2,
                operation_id: value.operation_id.clone(),
                generation: actor.actor_generation(),
                transcript_hash: th.clone(),
                r#match: true,
            })
            .await?;
    }
    for _ in 0..24 {
        if exchange(rig).await?.0 == "proposal_pending" {
            break;
        }
    }
    rig.clock.advance_ms(1001);
    rig.primary
        .approve(&Approve {
            schema: "ramflux.pairing.Approve.v2".into(),
            version: 2,
            operation_id: value.operation_id,
            generation: rig.primary.actor_generation(),
            transcript_hash: th,
            proposal_hash: rig.primary.displayed_proposal()?,
            approved: true,
        })
        .await?;
    for _ in 0..24 {
        if exchange(rig).await? == ("completed".into(), "completed".into()) {
            return Ok(());
        }
    }
    Err("test: original linked enrollment did not complete".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn pairing_full_cleanup_cannot_discharge_an_enrollment_without_a_full_stage() -> TestResult
    {
        let hold = ClockHold::new();
        let result = crate::bus::credentials::contract_tests::deadline(Box::pin(run())).await;
        hold.finish().await?;
        result
    }
    async fn run() -> TestResult {
        let mut rig = Box::pin(Rig::open()).await?;
        let result = rig
            .primary
            .begin(Begin {
                schema: "ramflux.pairing.Begin.v2".into(),
                version: 2,
                capabilities: vec!["message".into(), "sync".into()],
                lease_not_before: rig.now,
                lease_expires_at: rig.now + 86_400,
                display_name: "Ordinary enrollment".into(),

                device_label: None,
                platform: None,
                rendezvous_qr: None,
            })
            .await?;
        let Outcome::Begin { value } = result.outcome else {
            return Err("test: actual enrollment invitation missing".into());
        };
        let before = {
            let slot =
                rig.participant_a.db.lock().map_err(|_| "test: original enrollment writer")?;
            slot.as_ref().ok_or("test: original writer absent")?.pairing_live_rows()?
        };
        assert_eq!(before.len(), 1, "test: enrollment cleanup oracle had no live row");
        assert!(
            !rig.participant_a.mark_full_data_terminal(
                &value.operation_id,
                value.generation,
                "cancelled"
            )?,
            "test: a full-data owner discharged an ordinary enrollment obligation"
        );
        {
            let slot =
                rig.participant_a.db.lock().map_err(|_| "test: retained enrollment writer")?;
            assert_eq!(
                slot.as_ref().ok_or("test: retained writer absent")?.pairing_live_rows()?,
                before,
                "test: unrelated full cleanup rewrote ordinary enrollment state"
            );
        }
        rig.primary.lock().await?;
        Ok(())
    }

    fn seed_active_devices(rig: &mut Rig, target_active: usize) -> TestResult {
        for idx in 1..target_active {
            let account =
                crate::custody::load_account(&rig.source.root.0, "component-source", rig.now)?;
            let active = account
                .record()
                .body
                .devices
                .iter()
                .filter(|device| device.status == ramflux_protocol::DeviceSetStatus::Active)
                .count();
            if active >= target_active {
                break;
            }
            let device_id = format!("seeded-sibling-{active}");
            let branch = ramflux_crypto::create_custody_device_branch(
                &account.record().body.principal_id,
                &device_id,
                1,
                ramflux_crypto::random_32()?,
            );
            let agreement = ramflux_crypto::X25519KeyPair::from_seed(ramflux_crypto::random_32()?);
            let mut cert = account
                .record()
                .body
                .devices
                .iter()
                .find_map(|d| d.branch_certificate.as_ref().map(|env| env.body.clone()))
                .ok_or("test: primary branch certificate missing")?;
            cert.device_id.clone_from(&device_id);
            cert.device_epoch = 1;
            cert.capabilities = ramflux_protocol::custody::LINKED_SECONDARY_BRANCH_CAPABILITIES
                .into_iter()
                .map(str::to_owned)
                .collect();
            cert.branch_signing_public_key = branch.hybrid_public_key()?;
            cert.agreement_identity_public_key =
                ramflux_protocol::encode_base64url(agreement.public);
            cert.cert_id = ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?);
            let layer = ramflux_crypto::custody::sign_enrollment_layer(&branch, &cert)?;
            let primary = account.group_primary(rig.source.vault.as_ref())?;
            let certified = primary.certify_branch(cert)?;
            let record = primary.enroll_device(account.verified(), certified, layer, rig.now)?;
            let publication = Publication { record: record.clone(), compacted_ids: None };
            let authority =
                CustodyAuthority { publication: publication.clone(), custodian_publication: None };
            crate::custody::accept_publication(
                &rig.source.root.0,
                "component-source",
                &authority,
                rig.now,
            )?;
            rig.node.persist_head(&publication, rig.now)?;
            rig.primary.rebase_idle(object_hash(&record)?, record.body.device_set_epoch);
        }
        Ok(())
    }

    async fn drive_writer<T>(
        work: impl std::future::Future<Output = Result<T, SdkError>>,
        service: &mut crate::custody::pairing::PairingLocalWriterService,
        client: &crate::RamfluxClient,
    ) -> Result<T, SdkError> {
        let signal = service.work_signal();
        tokio::pin!(work);
        loop {
            tokio::select! {
                result = &mut work => return result,
                () = signal.notified() => {
                    service.try_apply_client(client)?;
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn pairing_allows_eighth_active_device_and_refuses_ninth_at_begin() -> TestResult {
        let hold = ClockHold::new();
        let result = crate::bus::credentials::contract_tests::deadline(Box::pin(async {
            let mut rig = Box::pin(Rig::open()).await?;
            let max = ramflux_protocol::custody::MAX_ACTIVE_DEVICES;
            seed_active_devices(&mut rig, max - 1)?;
            Box::pin(enroll(&mut rig)).await?;
            let saturated =
                crate::custody::load_account(&rig.source.root.0, "component-source", rig.now)?;
            let active = saturated
                .record()
                .body
                .devices
                .iter()
                .filter(|d| d.status == ramflux_protocol::DeviceSetStatus::Active)
                .count();
            assert_eq!(active, max, "test: 8th active device enrollment must succeed");

            let persist_before = rig.node.persist_calls.load(std::sync::atomic::Ordering::Acquire);
            let live_before = {
                let slot = rig.participant_a.db.lock().map_err(|_| "test: writer lock")?;
                slot.as_ref().ok_or("test: writer missing")?.pairing_live_rows()?.len()
            };
            let refused = rig.primary.begin(admission_begin(rig.now)).await.err();
            assert!(
                matches!(refused, Some(SdkError::PairingCode("DeviceLimitReached"))),
                "test: 9th active device begin must return DeviceLimitReached, got {refused:?}"
            );
            assert_eq!(
                rig.node.persist_calls.load(std::sync::atomic::Ordering::Acquire),
                persist_before,
                "test: refused begin must not persist any node head"
            );
            let live_after = {
                let slot = rig.participant_a.db.lock().map_err(|_| "test: writer lock")?;
                slot.as_ref().ok_or("test: writer missing")?.pairing_live_rows()?.len()
            };
            assert_eq!(live_after, live_before, "test: refused begin must not record live row");

            rig.participant_a.return_client(&mut rig.source.client)?;
            let mut service = rig.primary.bind_frontend_writer(rig.source.client.account_db()?)?;
            let writer_refused = drive_writer(
                Box::pin(rig.primary.begin(admission_begin(rig.now))),
                &mut service,
                &rig.source.client,
            )
            .await
            .err();
            assert!(
                matches!(writer_refused, Some(SdkError::PairingCode("DeviceLimitReached"))),
                "test: frontend writer begin must return DeviceLimitReached, got {writer_refused:?}"
            );
            rig.primary.lock().await?;
            rig.secondary.lock().await?;
            Ok(())
        }))
        .await;
        hold.finish().await?;
        result
    }

    #[tokio::test(start_paused = true)]
    async fn pairing_failed_prepare_enrollment_never_sends_approval_frame_to_joiner() -> TestResult
    {
        let hold = ClockHold::new();
        let result = crate::bus::credentials::contract_tests::deadline(Box::pin(async {
            let mut rig = Box::pin(Rig::open()).await?;
            seed_active_devices(&mut rig, ramflux_protocol::custody::MAX_ACTIVE_DEVICES - 1)?;
            rig.participant_a.return_client(&mut rig.source.client)?;
            let mut service = rig.primary.bind_frontend_writer(rig.source.client.account_db()?)?;
            let begun = drive_writer(
                Box::pin(rig.primary.begin(admission_begin(rig.now))),
                &mut service,
                &rig.source.client,
            )
            .await?;
            let Outcome::Begin { value } = begun.outcome else {
                return Err("test: expected Begin outcome".into());
            };
            rig.secondary.join(admission_join(value.invite_token)).await?;
            let mut sponsor = std::mem::replace(
                &mut rig.primary,
                make_secondary_actor(
                    rig.relay.clone(),
                    PairingConfig { enabled: true, extra_root_ca_pem: None },
                    rig.participant_b.clone(),
                    None,
                ),
            );
            let mut joiner = std::mem::replace(
                &mut rig.secondary,
                make_secondary_actor(
                    rig.relay.clone(),
                    PairingConfig { enabled: true, extra_root_ca_pem: None },
                    rig.participant_b.clone(),
                    None,
                ),
            );
            Box::pin(confirm_to_proposal_pending(
                &mut rig,
                &mut sponsor,
                &mut joiner,
                &mut service,
                &value.operation_id,
            ))
            .await?;
            // Concurrent 8th active device enrolls before sponsor approves: prepare_enrollment_in
            // fails locally and must not queue or flush Approval { approved: true } to joiner.
            seed_active_devices(&mut rig, ramflux_protocol::custody::MAX_ACTIVE_DEVICES)?;
            let approval = Approve {
                schema: "ramflux.pairing.Approve.v2".into(),
                version: 2,
                operation_id: value.operation_id.clone(),
                generation: sponsor.actor_generation(),
                transcript_hash: sponsor.displayed_transcript()?,
                proposal_hash: sponsor.displayed_proposal()?,
                approved: true,
            };
            let refused = drive_writer(
                Box::pin(sponsor.approve(&approval)),
                &mut service,
                &rig.source.client,
            )
            .await
            .err();
            assert!(
                matches!(refused, Some(SdkError::PairingCode("HeadChanged"))),
                "test: stale-head approve must fail before sending Approval, got {refused:?}"
            );
            rig.clock.advance_ms(1001);
            assert_eq!(
                phase(joiner.sync_relay().await?)?,
                "proposal_pending",
                "test: failed prepare_enrollment_in leaked Approval frame to joiner"
            );
            let cancel = ramflux_protocol::custody::pairing::local_dto::Cancel {
                schema: "ramflux.pairing.Cancel.v2".into(),
                version: 2,
                operation_id: value.operation_id,
                generation: sponsor.actor_generation(),
            };
            drive_writer(Box::pin(sponsor.cancel(&cancel)), &mut service, &rig.source.client)
                .await?;
            rig.clock.advance_ms(1001);
            assert_eq!(
                phase(joiner.sync_relay().await?)?,
                "cancelled",
                "test: joiner must cancel cleanly when sponsor cancels after refused approve"
            );
            sponsor.lock().await?;
            joiner.lock().await?;
            Ok(())
        }))
        .await;
        hold.finish().await?;
        result
    }

    async fn confirm_to_proposal_pending(
        rig: &mut Rig,
        sponsor: &mut PairingActor,
        joiner: &mut PairingActor,
        service: &mut crate::custody::pairing::PairingLocalWriterService,
        operation_id: &str,
    ) -> TestResult {
        for _ in 0..24 {
            rig.clock.advance_ms(1001);
            drive_writer(Box::pin(sponsor.sync_relay()), service, &rig.source.client).await?;
            rig.clock.advance_ms(1001);
            joiner.sync_relay().await?;
            if sponsor.displayed_transcript().is_ok() && joiner.displayed_transcript().is_ok() {
                break;
            }
        }
        let th = sponsor.displayed_transcript()?;
        assert_eq!(th, joiner.displayed_transcript()?, "test: SAS mismatch");
        rig.clock.advance_ms(1001);
        let c1 = Confirm {
            schema: "ramflux.pairing.Confirm.v2".into(),
            version: 2,
            operation_id: operation_id.into(),
            generation: sponsor.actor_generation(),
            transcript_hash: th.clone(),
            r#match: true,
        };
        drive_writer(Box::pin(sponsor.confirm(&c1)), service, &rig.source.client).await?;
        rig.clock.advance_ms(1001);
        let c2 = Confirm {
            schema: "ramflux.pairing.Confirm.v2".into(),
            version: 2,
            operation_id: operation_id.into(),
            generation: joiner.actor_generation(),
            transcript_hash: th,
            r#match: true,
        };
        joiner.confirm(&c2).await?;
        for _ in 0..24 {
            rig.clock.advance_ms(1001);
            let p = phase(
                drive_writer(Box::pin(sponsor.sync_relay()), service, &rig.source.client).await?,
            )?;
            rig.clock.advance_ms(1001);
            joiner.sync_relay().await?;
            if p == "proposal_pending" {
                return Ok(());
            }
        }
        Err("test: ceremony did not reach proposal_pending".into())
    }
}
