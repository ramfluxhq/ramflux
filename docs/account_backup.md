# Account backup and restore

The background job API exports encrypted account content and restores it into a
private encrypted generation. It reuses the authenticated streaming archive
implementation described in [backup_stream_format.md](backup_stream_format.md).
An archive carries content, its encrypted database key and public identity
proofs. It carries no device signing authority, recovery consent or primary
vault secret. There is no server escrow.

## Three independent secrets

The user chooses the archive passphrase. Creating an archive requires at least
15 Unicode scalar values after NFC normalization and rejects blocked secrets.
There are no character-class composition rules. Opening an archive authenticates
the supplied archive secret; it does not silently replace that secret with a
local code or recovery phrase. A header authentication error cannot distinguish
a wrong passphrase from a modified authenticated header.

A new restore installation separately requires a user-chosen six-digit local
account code. This code protects the installation's local database key through
the configured primary vault. It is not an archive passphrase. Existing accounts
must already be unlocked and must not supply a new-install code when merging.

The recovery phrase belongs exclusively to an explicit recovery ceremony.
Installing content never invokes that ceremony or authorizes networking.

## Job methods and results

All methods require an attended human frontend. Establish an attended
subscription on the same connection before calling them. Account-scoped calls
must match that connection's attended account; an agent cannot access backup
jobs through its own account, a wildcard subscription or raw journal reads.

| Method | Request fields | Result |
|---|---|---|
| `account.backup.create` | Account ID; `output_path`, archive `passphrase`, optional `allow_missing_attachments` | A new backup job |
| `account.restore.verify` | `input_path`, archive `passphrase` | A restore job; authenticated preview appears only after complete verification |
| `account.restore.install` | `job_id`; fresh install also supplies the independent local code in `passphrase` | Admitted install job |
| `account.backup.jobs` | Optional account ID; optional `job_id` and `missing_after` for attachment diagnostics | Authorized retained jobs or a bounded diagnostic page |
| `account.backup.cancel` | `job_id` | Cancelled job after worker/staging drain |

Jobs have an ID, kind, monotonically increasing row `seq`, state, progress and
optional counts, archive bytes, authenticated preview, attachment checks,
restored/kept-newer counts, installed account/networking and typed error. Polling
replies include the local file path; event metadata leaves `path` empty.

Backup states are `preparing` → `writing` → `done`. Restore states are
`verifying` → `verified` → `installing` → `done`. Work can fail before completion;
pre-install work can also be cancelled. Cancellation during installation is
refused. Phase and terminal changes wake event publication immediately; repeated
progress within a phase is coalesced.

One job is active at a time. Retained job history is bounded to 32 rows. Verified
staging expires after 30 minutes and must then be verified again. Missing fresh
installation setup, a locked existing account or another preflight refusal
leaves verified staging intact: correct the request and retry the same job.
After admission, an install failure is terminal and its staging is discarded.

`done` means content is committed and the installed account result is available.
The account remains closed until explicit local-code unlock. Networking can
remain `networking_pending`; this is a successful content result.

## Failures

Synchronous errors carry `body.failure`; background failures carry `job.error`.
Both use the same projection: `code`, `retryable`, optional measured
`needed_bytes`/`available_bytes`, attachment details and `vault_reason`. Existing
outer bus error codes remain available. Never classify an error by parsing its
message, and never log request secrets or underlying key-bearing SQL.

Relevant codes are `app_locked`, `account_locked`, `account_busy`,
`restore_setup_required`, `authorization_rejected`, `wrong_passphrase`,
`tampered`, `truncated`, `unsupported_version`, `schema_reset_required`,
`insufficient_space`, `unreadable`, `not_writable`, `staging_expired`,
`interrupted`, `custody_unavailable`, `unknown_job`, `invalid_job_phase`,
`invalid_request`, and attachment/identity conflict codes.
`account_locked` requires local-code unlock; `app_locked` requires the separate
application-lock ceremony. Space fields are supplied when measured, not guessed.

For `custody_unavailable`, `vault_reason` is one of `missing`, `corrupt`,
`permission`, `locked`, `busy`, `primary_unavailable`. Provider initialization
or import corruption maps to `corrupt`; unsupported/missing primary capability
or an unavailable service maps to `primary_unavailable`. A busy provider is
retryable. None of these failures triggers another provider or escrow fallback.

## Account events, daemon completion and reconnect

The topic is `account.backup.job.changed`. An attended account subscription requires
an open account reader and may combine it with ordinary message topics. An explicit
backup journal subscription before unlock is refused as `account_locked`; use the
daemon route while closed and open the account subscription after unlock. Associated jobs are committed by the
account writer into the existing account journal and replay through the normal
router. The frame's `account_id` is that account, and the frame's `seq` is the
account journal cursor. The job body's `seq` is a separate row version.

Before an account exists, open the daemon subscription with no account ID,
`topics: ["account.backup.job.changed"]` and `attended_frontend: true`.
The daemon route remains available for restore completion while the account is
closed. Its frame has no account ID and uses the bounded daemon replay cursor;
never pass that cursor to an account subscription. Authentication determines
archive account association; unauthenticated archive bytes never bind identity.

Account switching replaces the subscription. Lists, live events and replay all
apply account scope, human attendance and application-lock visibility. Hidden
rows advance internal replay cursors without exposing their body. Queued job
frames carry the affected account's lock epoch, so a later lock invalidates them.

While an account writer is closed or quiesced, event handoff retains at most the
first and latest row of each phase for each retained job. After explicit unlock,
those rows commit to that account journal. Reconcile using `account.backup.jobs`
and deduplicate by `(job_id, job.seq)` across daemon and account routes. A journal
append is idempotent by that same pair. A missing reply is not permission to
start another installation.

On `stream.lagged` or `resync_required`, reconcile the job list and establish a
fresh subscription/cursor. After daemon restart, in-memory jobs, pending events
and verification staging are gone. Reverify an archive before another install.
Previously committed journal metadata may replay as history; it is not a live
job handle. The committed account generation and product reads determine what
was installed, even if the completion reply was lost.

## Installation and authority

Verify authenticates the full encrypted stream including its end marker,
checks the database and attachments, and stages encrypted private files.
Installation rechecks staged input, quiesces only the affected account, merges
into an encrypted candidate, checks integrity and contribution, syncs files and
commits the generation selector. Existing newer data and erasure fences survive
a merge. A failed candidate never selects partially merged data.

A fresh data installation uses independently admitted local custody setup.
Public archive identity does not select a trusted node or import a device key.
Confirm the intended node through the product's node admission flow. Explicit
`account.unlock` opens local content. Separate `account.recover.begin` and
`account.recover.confirm` perform user-authorized phrase recovery, on the same
client connection, with the installed account, local code and confirmed anchor.
Recovery can revoke other devices; it is never an automatic restore step.

Historical data cannot remove a newer local erasure fence. An attachment shared
by several messages retains bytes until its last owner is removed; explicit
standalone retention remains independent. An archive made before an erasure can
remain an external copy. Restore does not revoke exports, relay copies or bytes
already delivered to another device.

## Native host lifetime

The SDK accepts filesystem paths, not picker/content URIs. Copy picker input into
a private host file or hold the platform access grant until the job is terminal.
Keep output access alive through publication. A successful verify does not make
it safe to delete the staged input before the host has completed its workflow.

Retain the native custody provider and its callback context until the final SDK
task releases them. Callbacks are synchronous, must respect the supplied buffer
bounds and must not re-enter the SDK. They must return the typed missing,
corrupt, permission, locked, busy or primary-unavailable status rather than
formatting a secret into an error. Cancellation or dropping one UI awaiter does
not prove a background job has stopped; observe its terminal row first.

## Reference CLI and acceptance

`rf account backup export --account ACCOUNT --out ARCHIVE` creates an archive;
`rf account backup import --in ARCHIVE` verifies and installs one. The archive
secret comes from `RAMFLUX_ACCOUNT_BACKUP_PASSPHRASE` or `--passphrase-env`.
For a fresh installation, `--new-passphrase-env` supplies the independent local
six-digit code. Keep secret values out of shell history and captured output.

SDK compilation is not phone acceptance. Verify create/list/verify/restore
through the real C ABI on iOS and Android, then physical devices on both
platforms, including picker access and provider lifetimes. Crash acceptance
requires an externally controlled selector-publication cut with a recorded
observation and product reads after restart; an uncontrolled kill is insufficient.
