# Reference CLI

`rf` sends commands to the local daemon selected by `--socket`. Start that daemon
with `rf daemon start` and configure its node before creating an account.

## Daemon diagnostics

Set `RUST_LOG` when starting the daemon to enable diagnostics, for example
`RUST_LOG=ramflux_sdk=info rf daemon start`. Logs go to stderr, so redirect the
daemon's stderr to a file if persistent diagnostics are needed. Without
`RUST_LOG`, logging is off. Held inbound entries are logged at info with their
`inbox_seq`, error `kind` and `reason`; terminal dead letters and retry exhaustion
are logged at warn with the same fields and an `outcome`. Use
`RUST_LOG=ramflux_sdk=debug` for additional SDK diagnostics. Set the filter before
starting the daemon; changing the environment of a later CLI command does not
change a running daemon's filter.

For background operation, use `RUST_LOG=ramflux_sdk=info rf daemon start
2>daemon.log &`. A ready daemon writes an info event to that file. Attachment
failures log the object id, failing check and fixed error category; access grants,
keys and transport response bodies are excluded.

An invalid `RUST_LOG` value produces one stderr warning and leaves daemon logging
disabled; the daemon continues to start. Hold and dead-letter diagnostics include
the envelope, source device and target delivery identifiers. Unrouted inbound
entries also emit an info-level hold with a reason.

## Prepared file attachments

Create and confirm a node, create both accounts, and exchange contact cards so
each peer home is pinned. Large attachments stay disabled until an explicit
enable. Account creation does not enable them. After the node is live, pin the
home relay authority once per account:

```sh
rf attachment enable --account ACCOUNT --from-node
```

`--from-node` reads that authority through the live gateway. A later enable
with a different pin is refused as a duplicate operation. Until this pin
exists, a prepare begin refuses with `large_attachments`.

Send a file with `rf dm send` or `rf group send` and repeated `--attach PATH`
(at most sixteen files, one prepare each). Do not pass `--relay-url` or
`--attachment-chunk-size`. Those flags are retired: the command returns a
content refusal and does not read them. Do not combine `--attach` with
`--media-ref`.

The CLI streams each file in 512 KiB chunks, finishes with the plaintext byte
length and the lowercase hex BLAKE3 of those bytes (no domain separator), then
calls `conversation.send` with
`{conversation_id, text, prepares:[{prepare_id}]}`. A group send also supplies
`group_id`. The retired `attachments` field, and a mix of `prepares` with
prebuilt `media`, are refused.

The peer enables the same way before importing a remote file, because import
reads the pinned relay authority. Retrieve the exact plaintext with:

```sh
rf attachment import --account ACCOUNT --message MESSAGE_ID --index 0 --output PATH
```

`--media-ref` is the separate prebuilt r4 MediaRef path and does not upload
bytes. See "Prepared attachment references" below.

## Object relay fetch

`rf object fetch`, `rf object get` and `rf object list` are a separate object
path. They are not how a `--attach` send is retrieved. Keep the selected node
profile's identity and certificate pin. The relay address can be an IP address
and need not equal the node id. Do not substitute the discovery HTTP or gateway
address for that profile.

The receiver can still run `rf dm read --account=ACCOUNT --conversation=CONVERSATION`.
It synchronizes and reads the durable typed message model. On this object path,
media references appear in the message content and `rf object fetch` reports
transfer state.

Pass `--wait 240` to poll deferred fetches within a caller-owned budget in seconds.
The default, `--wait 0`, makes one read. While waiting, a generic failure exits
immediately; `attachment fetch deferred; retry object.fetch` exits with status 1
only when the wait budget ends. Each daemon page remains bounded to 20 seconds,
and each SDK fetch to 60 seconds. Deferred fetches resume verified chunks and
confirmed relay acknowledgements. The daemon logs `scheduler_fetch_deadline`
when a page window expires.

An upload grant expires 240 seconds after it is issued at upload, rather than
240 seconds after the recipient starts reading. Missing bytes still require a
valid grant. Once all encrypted chunks are cached, an unexpired ACK-capable
grant still completes the remaining relay acknowledgements before the import
commits. After expiry, verified cached bytes can finish locally without contacting
the relay or renewing the grant. A cached-completion check that observes local
deletion or sender revocation refuses the import and discards its cached chunks. A completed import removes its
durable ACK progress rows. Repeat a read
or run `rf object fetch --account=ACCOUNT --object=OBJECT --operation-id=OPERATION` to resume a
retryable failed attempt. The fetch command prints its compact receipt and exits with status 1
on failure. Deleted or revoked attachments report `attachment deleted` and `retryable: false`;
retrying cannot restore access. The same typed error ends `rf dm read --wait` immediately when
an in-progress fetch observes revocation. Object and message attachment lists omit revoked
objects, including references revoked before their first import.
An attachment already revoked before `rf dm read --wait` starts is omitted from the message's
attachment list; the containing message remains visible.
`rf object list --account=ACCOUNT` lists available metadata on either side, using
bounded directory pages rather than embedding ciphertext.
Existing object data and attachment references remain readable.
After fetching, save the file with
`rf object get --account=ACCOUNT --object=OBJECT_ID output.bin`.
Scripts that previously consumed payload fields from `rf object list` should use
`object get` or the SDK's bounded object-read APIs; `object_id` remains the list
selector. The legacy SDK `object.list` response remains unchanged when it fits
the bus frame limit; oversized responses return an error directing callers to
`object.directory`.

## Native groups

A born-v3 group has one signed conversation, selected at creation. `rf group
create` uses the group id for that conversation. Later `group send`, `group refresh` and `group
history` commands address the group by `--group-id`; both participants therefore
use the same group history.

When a native account is unlocked, cached group links from earlier CLI versions
are reconciled with the verified signed conversation before networking starts.
Group commands also reconcile their selected group before applying a control.
Unrelated group metadata and existing conversation/history records are retained.
Empty selector conversation threads created by earlier versions remain visible
by design; this repair does not sweep or delete them.

Group administration (each prints the bus JSON; the commands that carry a retry
identity take an optional `--operation-id`, a fresh one is generated when omitted):

```sh
rf group member unban --account A --group-id G --anchor ANCHOR
rf group bans list --account A --group-id G [--cursor ANCHOR] [--limit N]
rf group owner transfer --account A --group-id G --to ANCHOR [--operation-id ID]
rf group dissolve --account A --group-id G [--operation-id ID]
rf group join --account A cancel --request-id REQUEST_ID [--operation-id ID]
```

For an online handover to another of your own devices, use `--to ANCHOR/DEVICE_ID`.
Using your own anchor alone selects the requesting device. The current owner device must be
online to execute the transfer; retry a queued request with the same operation ID. Check the
returned owner device, then remove the old device. Removing or recovering an account device
does not itself transfer group ownership, and revoking the owner's device before the handover leaves the group without an owner able to act.

`group bans list` is admin-only and reads local state. `group member unban` needs no
operation id.

Free-text `--body` and `--name` values can start with a hyphen in either split or
`--flag=value` form. Administrative token parsing is unchanged; use the equals
form when an admin token starts with a hyphen.

## Native backup and fresh installation restore

A native backup contains account data and public identity evidence. It contains no
private signing credentials and cannot authorize a new device. Export an unlocked
account with an archive passphrase supplied through an environment variable:

```sh
rf --socket /tmp/source.sock account backup export --account=SOURCE_ACCOUNT \
  --out account.rfb --passphrase-env=RAMFLUX_ACCOUNT_BACKUP_PASSPHRASE
```

On a fresh daemon, import requires a separate local data passphrase. Set
`RESTORED_LOCAL_PASSPHRASE` privately to the new local encryption password; it is
independent of `RAMFLUX_ACCOUNT_BACKUP_PASSPHRASE`, which decrypts the archive.
Neither password belongs on the command line or in a log.

```sh
rf --socket /tmp/restored.sock account backup import --in account.rfb \
  --passphrase-env=RAMFLUX_ACCOUNT_BACKUP_PASSPHRASE \
  --new-passphrase-env=RESTORED_LOCAL_PASSPHRASE
rf --socket /tmp/restored.sock account list
rf --socket /tmp/restored.sock account status --account=RESTORED_ACCOUNT
```

Import verifies and installs contacts, conversations, history, groups and
attachments entirely offline. Missing fresh-install setup returns
`restore_setup_required`, naming `--new-passphrase-env`; the CLI refuses before
verifying an archive on an empty daemon. Existing-installation merges keep the
independently installed authority and local data key; omit the new-passphrase
option for those merges.

Success returns `local_account_id`, `networking: networking_pending` and
`next_command` as an exact argument array including the selected socket. The
SDK job row also includes `installed_account` with the local id and networking
state captured at installation. `account list.account_details` contains the
persisted account; `accounts` contains only unlocked accounts. The fresh account
is locked and its device is uncertified. `account status` shows this pending
state without unlocking it.

Configure and confirm the restored daemon's home node through `rf node add`,
`rf node confirm` and `rf node set-default` before recovery. Then run:

```sh
rf --socket /tmp/restored.sock account recover --account=RESTORED_ACCOUNT
rf --socket /tmp/restored.sock account status --account=RESTORED_ACCOUNT
rf --socket /tmp/restored.sock dm list --account=RESTORED_ACCOUNT --conversation=DM_THREAD
rf --socket /tmp/restored.sock group refresh --account=RESTORED_ACCOUNT \
  --group-id=GROUP_ID
rf --socket /tmp/restored.sock group history --account=RESTORED_ACCOUNT \
  --group-id=GROUP_ID
```

Recovery requires a local controlling terminal. Confirm the displayed account
fingerprint, enter the original account's 24 recovery words in the hidden prompt,
and enter the restored local data passphrase (the value of
`RESTORED_LOCAL_PASSPHRASE`, not the archive password). Recovery revokes all other
devices and certifies this installation's fresh signing branch. Ordinary custody
admission then publishes the replacement authority; networking becomes `live`
only after the exact durable publication acknowledgement. A node or admission
failure leaves the restored data persisted with networking pending; it does not
undo the offline import. Inspect `account status` and retry ordinary activation
with `rf account unlock --account=RESTORED_ACCOUNT
--passphrase-env=RESTORED_LOCAL_PASSPHRASE` after resolving node availability.
Never enter recovery words in response to an unsolicited network prompt.

## Agent credentials

After creating a headless participant, export its one-use data credential with
`rf account export-agent-credentials --account=AGENT --out=PRIVATE_PATH`.
The CLI resolves the human owner from the agent's custody record; the agent may
be active. Keep the owner unlocked and Live. Export does not switch accounts.
Use `--custodian=OWNER` for explicit selection; a different recorded custodian
is refused by name. If the record cannot name a custodian, the error identifies
the agent and directs the operator to pass `--custodian <owner id>`.
The daemon retains its custody and attended-access checks. Export creates a
private file, refuses to overwrite it, and consumes the credential once.
Account backup export keeps its existing explicit `--account` selection.

## Prepared attachment references

Generation 1 sends attachments in `Message.media`. Both `rf dm send` and
`rf group send` accept repeated `--media-ref PATH` arguments. Each file contains
one prepared r4 MediaRef JSON value including `largeManifest`; paths are bounded
to sixteen references and 2 MiB per JSON file. The SDK checks the inner manifest
hash, lengths and key slots before allocating an outgoing identity or sealing.
Prepare/upload the segmented attachment and its authorized capability before
sending its reference. This command does not upload bulk attachment bytes.
The r4 manifest requires verified layer-4 support from the recipient or group
cohort. Missing or insufficient declarations return `PeerUpgradeRequired`; the
sender does not replace media with its caption. Plain messages retain layer 3.

`--attach` is the live prepare path in "Prepared file attachments". `--relay-url`
and `--attachment-chunk-size` on `dm send` and `group send` are retired: they
return a content refusal and are not read. `--media-ref` stays the prebuilt r4
MediaRef path. It does not upload bytes, and it must not be combined with
`--attach`. Legacy relay and grant fields are never translated into the
generated message.


Message deletion uses the authenticated account as the author or current group moderator.
Use `rf dm delete --scope everyone` or `rf group message delete` to submit a
generated Delete to the verified recipient cohort. `--operation-id` retains one
event across retries. The SDK derives the tombstone from that event.
DM deletion defaults to offline `local` erasure; `--scope local` selects the same
behavior for a group message. Caller-selected tombstones and the old group
actor/reason inputs receive a typed Content refusal.
