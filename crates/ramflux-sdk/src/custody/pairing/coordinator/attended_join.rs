// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Keep the initiating private input window alive until the recipient actually stages.
use super::{Join, LocalResult, PairingActor, PairingRole, SdkError, terminal};
impl PairingActor {
    pub(in crate::custody::pairing) async fn join_attended(
        &mut self,
        join: Join,
    ) -> Result<LocalResult, SdkError> {
        let mut result = match Box::pin(self.join(join)).await {
            Ok(result) => result,
            Err(error) => {
                self.retire_failed_attended_new_join(&error).await;
                return Err(error);
            }
        };
        // Direct protocol-only actors have no local credential operation to complete.
        if self.recipient_stage.is_none() {
            return Ok(result);
        }
        let remaining = self.with_ceremony(|ceremony| {
            Ok(ceremony.invitation.expires_at.saturating_sub(crate::custody::network_now()?))
        })?;
        let deadline =
            tokio::time::Instant::now() + std::time::Duration::from_secs(remaining.min(300));
        loop {
            if self.with_ceremony(|ceremony| {
                Ok(ceremony.commitment_ref.is_some() || terminal(&ceremony.phase))
            })? {
                return Ok(result);
            }
            if tokio::time::Instant::now() >= deadline {
                return self.fail("expired", "Expired").await;
            }
            // The original peer may not have sent its Offer yet, or the relay can
            // temporarily refuse a poll. Neither event ends the private input owner.
            tokio::time::sleep_until(
                deadline.min(tokio::time::Instant::now() + std::time::Duration::from_millis(500)),
            )
            .await;
            result = match Box::pin(self.sync_relay()).await {
                Ok(result) => result,
                Err(error) => {
                    self.retire_failed_attended_new_join(&error).await;
                    return Err(error);
                }
            };
        }
    }

    async fn retire_failed_attended_new_join(&mut self, error: &SdkError) {
        let setup_refused = matches!(
            error,
            SdkError::PairingCode("credential_input_refused" | "VaultUnavailable")
                | SdkError::PassphrasePolicy(_)
                | SdkError::CustodyVaultUnavailable
                | SdkError::CustodyVault(_)
                | SdkError::CustodyAccountConflict
        );
        if setup_refused
            && self.ceremony.as_ref().is_some_and(|c| {
                !terminal(&c.phase)
                    && c.role == PairingRole::Responder
                    && c.invitation.recipient_mode == "new"
                    && c.commitment_ref.is_none()
            })
        {
            let _ = self.fail("cancelled", "Retired").await;
        }
    }
}
