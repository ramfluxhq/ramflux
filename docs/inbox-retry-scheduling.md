# Retained inbox retry scheduling

A transient receive dependency retains the authenticated ciphertext under the
existing per-source hold limits. Receipt coverage allows later inbox entries,
including authenticated contact metadata, to make progress while projection waits.

The account's existing local-maintenance tick checks at most 64 due admission
keys without loading their ciphertext. For a live connection, one due key that is
not parked on a head refresh requests the existing receive planner's redrive.
An already requested redrive is coalesced. Durable backoff and selective dependency
revision handling decide when a key is due; the planner retains failed-pass backoff.

This local retry demand is independent of the push safety sweep, whose default
interval is 900 seconds. It does not alter the sweep interval, extend hold lifetime,
reset attempts, import contact consent, or bypass the authenticated Welcome epoch
floor. Retrying still authenticates current sender authority and requires actual
contact consent before projection. A parked head wakes through its existing head
refresh owner. Standalone receive continues to drain its normal due-retry page.
