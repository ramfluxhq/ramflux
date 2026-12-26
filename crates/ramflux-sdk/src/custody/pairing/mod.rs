// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Dormant pairing install-store and SDK coordinator. Default-off.
/// Same-user local subscription topic carrying only closed public pairing display events.
pub const PAIRING_EVENT_TOPIC: &str = "device.pairing.event";
pub(crate) mod activate;
pub(crate) mod admission;
mod coordinator;
mod full_bootstrap;
mod full_epoch;
mod full_io;
pub use full_epoch::{FullEpoch, FullPacketEpoch, FullResumeProofSigningRequest};
pub use full_io::{
    FullApplicationDraft, FullDeltaManifestDraft, FullLocalIoLoan, FullLocalIoPort,
    FullLocalIoService, FullReverseManifestDraft, FullTransferLocalIo,
};
pub mod full_generation;
pub use full_bootstrap::{
    FullBootstrap, FullBootstrapFrame, FullGrantSigningRequest, FullSourceManifestSigningRequest,
};
mod native_ports;
mod participant;
pub use activate::{Installation, PairingAuthorityQuery, activate_recipient, refresh_authority};
pub use native_ports::{NativePairingPublication, NativePairingQuery};
pub use participant::{
    FullPreparedTransferCandidate, FullRecipientNativeObservation, FullRecipientPublicationQuery,
    FullSourceCandidateObservation, FullSourceNativeObservation, FullSourcePublicationQuery,
    FullSourcePublished, FullSourceRetirementOutcome, FullSourceSubmission, FullTailContext,
    LocalPairingParticipant, ParticipantContext, retry_full_source_cleanup,
};
pub mod install_gate;
pub mod install_store;
pub(crate) mod local_credential;
pub mod private_credential;
pub(crate) mod publication;
pub(crate) mod recipient;
pub(crate) mod rendezvous;
pub mod sas_comparison;
pub mod transfer_payload;
mod transport;
pub(crate) use coordinator::ceremony_role;
pub use coordinator::{
    PairingActor, PairingIdentity, PairingLocalWriterService, handle_bus, install_actor,
    pairing_enabled, remove_actor, remove_actor_and_drain, validate_head_advance,
};
pub(crate) use coordinator::{
    PairingEventSubscription, bus_body, can_replace_staging_actor, install_actor_with_writer,
    pairing_event_stream, rebase_idle_actor, service_frontend, take_installed_recipient,
    work_signal,
};
pub use install_gate::{Admission, ReopenGate, reopen};
pub use install_store::{Install, decode, encode, write_installed, write_pending};
pub use local_credential::{
    CredentialOutcome, LocalCredentialProvider, PersistedReservation, SecretUtf8, acquire_setup,
    acquire_unlock, cancel_credential, load_reservation, persist_reservation, remove_reservation,
};
pub use publication::{
    HeadKind, HeadWrite, NodeHeadPersist, PublishedHead, acknowledge_as_responder, publish_head,
};
pub use recipient::{
    RecipientKeyStaging, RecipientStaging, StageExisting, StageNew, StagedRecipient,
    ordinary_networking_allowed, ordinary_session_admitted, stage_existing, stage_new,
    unadmitted_data_unlock, unlock_with_provider,
};
pub(crate) use sas_comparison::compare_bus;
pub use transport::{
    FreshPairingNative, FullClaimRequest, FullPairingTransport, FullPortFuture, FullRelayRequest,
    HttpRelay, PairingConfig, PairingNative, PairingTransport, PreparedCreate, PreparedIssue,
    ProofPairingNative,
};

#[cfg(test)]
mod component_tests;
#[cfg(test)]
mod prove_tests;
#[cfg(test)]
mod tests;

pub(crate) mod branch_renewal;
pub(crate) mod refresh_owner;

pub(crate) mod lease_wake;

pub(crate) fn require_enrollment_capacity(
    record: &ramflux_protocol::custody::Envelope<ramflux_protocol::custody::DeviceSet>,
) -> Result<(), crate::SdkError> {
    let active = record
        .body
        .devices
        .iter()
        .filter(|device| device.status == ramflux_protocol::DeviceSetStatus::Active)
        .count();
    if active >= ramflux_protocol::custody::MAX_ACTIVE_DEVICES
        || record.body.devices.len() >= ramflux_protocol::custody::MAX_ENROLLMENT_ROSTER
    {
        return Err(crate::SdkError::PairingCode("DeviceLimitReached"));
    }
    Ok(())
}
