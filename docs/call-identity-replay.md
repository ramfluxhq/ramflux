# Outgoing call identity refusals

A call invitation refused with `identity_change_pending` is terminal for that
operation ID while its identity-refusal record is retained. Accepting the
contact's identity change does not authorize replaying that invitation. Submit
a new `call.invite` with a new operation ID to attempt a later call.

The replay returns the original `contact` from the saved refusal, not a contact
rediscovered from a current device manifest. It does not refresh that identity,
resolve new call targets, reserve audio, create a call or send an invitation.
With the account open, the saved refusal is checked before network/head
readiness, call recovery, agent readiness and busy/capability/target checks.
Ordinary account admission, ownership and mailbox bounds still apply.

A first refusal may leave the ordinary operation reservation pending. That
pending receipt does not mask the saved identity refusal. For a reused explicit
operation ID, a different method/body still gets the existing fingerprint
conflict; a completed operation retains its existing response. Other methods
and unmatched pending operations retain their normal reconciliation behavior.
If no explicit operation ID was supplied, the call path uses its existing
request ID fallback for this refusal; a later request ID is a new attempt.

Refusal storage uses the existing account-local trust-pin terminal records,
content retention and 1024-live-row bound. Reads do not extend retention or
release/rewrite a pending operation receipt. Once the refusal record has been
pruned, a remaining pending operation stays subject to normal reconciliation;
it is not automatically retried or converted into a fresh invitation.

The first attempt still requires the existing discovery and authorization path
to establish a pending identity and save its refusal. This replay rule adds no
identity acceptance, network bypass for a new call, public method, wire field
or native client parameter. Incoming invitations with a pending identity change end immediately with
`end_reason: "identity_change_pending"` and are marked missed. They never
continue into audio reservation or busy admission, and their pending Ringing
control is discarded. Accepting the identity later does not revive that call;
late terminal controls retain this outcome.

The synced `CallSummaryOutcome` carries the distinct typed
`IDENTITY_CHANGE_PENDING` value (7). It is not a failed call and has no
`CallSummaryFailure` code, answering device/time, ringing set or duration.
Call history and imported summaries show the same `identity_change_pending`
reason. Unknown outcome values remain refused by normal call validation.
No compatibility alias or old-schema conversion is provided.
