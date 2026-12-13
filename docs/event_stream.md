# Account event stream

The daemon owns one sync driver and durable sequence journal per unlocked account.
Phones follow that journal with `bus.subscribe`: an account id, a set of `topics`,
and an optional `since_seq`. `*` selects all topics. A missing cursor starts at the
current head; a supplied cursor replays events strictly after that sequence, followed
by live changes. The response acknowledgement precedes replay on the same connection.
Events carry `seq` and `at`.

`subscription.open` opens ephemeral topics, backup jobs, pairing, and the
attended-frontend marker (an empty topic list). The ephemeral topics are
`state.changed`, `account.restore.finished`, `mcp.approval.request`, and
`message.transient`. That opener acknowledges `{"subscribed": true}` and
delivers those live events.

`account.session.changed` is not one of those topics and is not read from the
journal. After the daemon commits a session change, it pushes the event to
every live connection (local socket and C ABI), including connections that
never touched the account. A reader of `account.list` after the event sees
the new state. The body is
`{local_account_id, state, reason, generation}` and carries no secrets.
`state` is `unlocked`, `locked`, or `removed`. `reason` is `lock`,
`sign_out`, `unlock`, `switch`, `created`, `restored`, `removed`, or
`app_lock`. `generation` increases by one per account for each event in this
daemon process. Each connection keeps a bounded queue of these frames: a
newer frame for one account replaces only that account's pending frame.
`account.app_lock.changed` stays on its own last-frame slot. App-lock engage
uses reason `app_lock`. An unlock that also releases the fence uses reason
`unlock` and still sends `account.app_lock.changed`. A journal topic, including `*`, is refused with
`unsupported reader request` when the account reader is open, and `*` is refused
the same way before the reader exists. `bus.subscribe` is the supported
live-update method for phones.

## Resume and recovery

A fresh journal accepts `since_seq: 0`. A cursor equal to the last pruned sequence
also resumes: it has already consumed that sequence. A cursor below the durable
pruning watermark or above the current head receives `resync_required`, with
`floor_seq` and `head_seq` in the response body. Existing Rust SDK `request` and `request_frame` methods retain
`SdkError::LocalBus("<code>: <message>")`, including the `resync_required` prefix
used by existing clients. To inspect the bounds, opt into
`request_frame_structured(frame)`: daemon refusals become
`SdkError::LocalBusRefused { code, message, body }`. Alternatively,
`request_frame_response(frame)` returns the complete error frame without
normalizing it. Transport/deadline errors and secret-body erasure remain unchanged. `floor_seq` is the oldest retained sequence (or the head when no events
remain), not a requirement that the cursor itself still be retained. Separate
status retention and sticky protection can leave earlier events below the
pruning watermark.

On refusal, reload the account's read models and subscribe from the returned
head, retaining subsequent events while reconciling the snapshot. The ordinary
read-model/snapshot APIs and the subscription cursor must both participate in
this reconciliation; an old cached view alone cannot fill a journal gap.
A client whose daemon-side queue overflows receives `stream.lagged` with `last_delivered_seq`, `dropped_frame_id` and `dropped_topic` and reconnects
from that cursor. Replay is bounded and the account writer never waits for a
slow subscriber. Account lock or daemon stop closes the stream.

## Slow consumers and connection close

A slow consumer is handled in two distinct ways:

1. **Queue overflow (lag notice).** `stream.lagged` is sent only when the daemon-side
   per-connection outbound queue (64 frames) nearly fills while the socket still accepts writes.
   The daemon then queues one final `stream.lagged` frame for the overflowing subscription
   (existing frame shape; no new reason value) and drops that subscription. The notice keeps FIFO
   order: it arrives after every frame the subscription already delivered.
2. **Blocked socket (write deadline).** Each socket write has a 10 second deadline, extended to
   60 seconds once a subscription on the connection has lagged. A client that stops reading
   altogether blocks the socket before the queue can overflow, so no lag frame can be delivered:
   after the deadline the daemon closes the whole connection and the client reads EOF ("local
   bus closed") without a `stream.lagged` frame, possibly after draining frames already in the
   socket buffer. The daemon keeps running and accepts a new connection.

Clients must treat EOF as "reconnect, then resubscribe from the last applied cursor (or take a
new snapshot)". EOF is never an account lock: a lock arrives as an explicit app-lock frame.
Do not rely on receiving `stream.lagged` before EOF.

Every close is logged once at target `ramflux_sdk::bus` with `connection_id`, a typed `reason`
and `queued` (frames still queued): `peer_eof`, `write_timeout`, `write_error`,
`outbound_closed`, `connection_error` or `shutdown`. Every connection still open when the daemon
shuts down logs exactly one line with reason `shutdown`. A `stream.lagged` that cannot be queued is
logged with reason `outbound_full` or `outbound_closed`. No payloads or secrets are logged.

## Bounded journal pages

`stream.read` is an account-scoped reader-pool method. It accepts optional
`since_seq` and returns `bounds`, `cursor`, `resync_required` and at most 128
`events`. It does not include a `status` field or read current sync samples.
Only the subscription's first read attaches a coherent status snapshot to its
acknowledgement; the live 50 ms tail reads journal pages only. Use
`sync.status.get` for an explicit status refresh.

## Status transitions and retention

`sync.status` and `node.health` are durable state transitions. The first sample
is emitted, then an event is emitted only when semantic fields change. The
`last_run` timestamp alone does not create an event. The latest sample and the
last emitted semantic state are persisted in the same account transaction, so
idle polling and daemon restart do not manufacture transitions. `last_run` on
an event describes that transition's sample, rather than a periodic heartbeat.

`sync.status` compares `state` and `unrouted`. `node.health` compares `state`,
`transport`, and `node_id`. The node id comes from the account's persisted node
binding; legacy or manually configured endpoints without a binding emit null.
Endpoint addresses are never guessed to be node identities. A missing or
unparsable optional account manifest is logged and yields a null node id; it
does not prevent account readers from starting.

`sync.status.get` is an account-scoped reader-pool method. Its response, also
included in every successful `bus.subscribe` acknowledgement, has:

```json
{
  "last_run": 2000,
  "sync_status": {"seq": 1, "at": 1000, "body": {"state": "idle", "unrouted": 0, "last_run": 2000}},
  "node_health": {"seq": 2, "at": 1000, "body": {"node_id": null, "state": "connected", "transport": "quic", "last_run": 2000}}
}
```

Each body has exactly the corresponding event payload shape, with the latest
poll's `last_run`. `seq` and `at` identify its last semantic transition, while
`last_run` can advance without an event. Those coordinates persist even after
the journal transition is pruned. A subscriber at the head therefore gets the
current status without waiting for a transition. Clients displaying “last synced”
can refresh `sync.status.get`; event timestamps are not heartbeats. Both samples
and `last_run` are null before the first completed sync. Older persisted samples
recover coordinates from retained journal rows; if that historical row was
already pruned before upgrade, only its coordinates are null until a transition.
Subscription samples and replay bounds share one database snapshot. Writer-side
reader initialization resolves each older sample's transition coordinates once,
including a durable JSON `null` when no retained transition exists. A saved miss
survives account reopen and prevents subsequent status reads from rescanning the
journal. A later semantic transition replaces those null coordinates atomically.

The account writer installs `runtime_journal_topic_seq(topic, seq)` during its
idempotent runtime-schema transaction, replacing the redundant single-topic
indexes. Both latest-transition lookups and contact-journal redaction use its
leading topic key. Failed schema upgrades roll back the index replacement. No
writer-version floor is required: this changes indexes, not row formats, and
older SQLite writers maintain the compound index normally. No operator data
repair is needed; reverting to an older binary can recreate a redundant index,
which a subsequent upgrade consolidates again.

Ordinary journal events default to a 10,000-event count budget and seven-day
age limit (`RAMFLUX_EVENT_MAX_COUNT`, `RAMFLUX_EVENT_MAX_AGE_SECONDS`). Status and
health transitions never consume that count budget. They have their own combined
128-transition budget and the same age limit. Unacknowledged sticky safety or
approval events remain protected. Removing any actual event, including an old
status transition, advances the durable pruning watermark: a client that missed
it may still need resynchronization even if its message events remain retained.
Repeated unchanged idle samples neither allocate journal sequences nor evict
messages. Real state flapping remains observable and bounded.

The stream is account scoped. Daemon-wide account/node directory subscriptions
are a separate API concern.

## Attachment transfer snapshots

Topic `attachment.transfer.changed` carries the state of one outgoing attachment upload. A
client subscribes with `bus.subscribe` and `topics: ["attachment.transfer.changed"]`; each
event arrives as a `stream` frame whose `topic` is that name and whose `body` is the snapshot
below. Events are appended to the account journal, so they replay in `seq` order and follow
the journal's retention and resync rules.

```json
{"transfer_id":"prepare-id","prepare_id":"prepare-id","operation_id":"op","client_message_id":null,"message_id":null,"import_id":null,"direction":"upload","phase":"uploading","generation":1,"total_bytes":4194320,"accepted_bytes":4194320,"uploaded_bytes":524288,"unique_bytes":524288,"verified_bytes":null,"expires_at":1800000000,"reason_code":null,"retryable":false}
```

- `transfer_id` and `prepare_id` are the account-scoped prepare id. `generation` is the payload
  generation.
- All counts are ciphertext bytes. `accepted_bytes` is the sealed total, `uploaded_bytes` and
  `unique_bytes` are the slice bytes confirmed by the durable ACK journal. A retry never
  double-counts, so counts may only rise except when the relay stops confirming a slice.
- `phase` is one of `uploading`, `paused`, `uploaded`, `failed`. `reason_code` and `retryable`
  are set for `paused` (retryable) and `failed`.
- Progress snapshots are published at most once every 250 ms per transfer; phase changes are
  always published. `seq` increases monotonically across the account journal.
- The body holds no paths, file names, captions, keys, grants or raw errors.

A download uses the same topic. `transfer_id` and `import_id` are the import id.
`message_id`, `index`, and `operation_id` are the admitting import. `operation_id` is the
`operation_id` from that import body. `paused` is true while a user pause holds the worker.
Byte counts are the verified ciphertext bitmap, not a guessed progress. `phase` stays
`pending` across pause and resume; each of those publishes a new journal revision. List rows
carry the same identity fields and the same `paused` value.
