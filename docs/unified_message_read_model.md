# Unified message read model

This is the contract between the SDK and message consumers: the `rf` command
line client, `rf-tui`, and agent-host. It defines the JSON a consumer reads for a
conversation and the events it follows to stay current.

The SDK and `rf` use this contract at storage generation 1. Opening generation-0
stores requires an explicit profile reset; old output and codec paths are retired.
The activation candidate requires exact-head validation before release.

Contract name: `ramflux.message.read_model.v1`. Every response carries it in
`schema`. Fields are only added within this name; a removal or a change of
meaning uses a new name.

## Rules

1. **The durable store is the only source.** Every response is rebuilt from the
   account store. No response depends on an in-memory delivery page, so a daemon
   restart or a long unread backlog cannot hide a committed message.
2. **Events are hints; the cursor is the truth.** A client applies change
   batches by `journal_sequence`. A bus event tells it to ask for the next
   batch. Losing an event never loses a message.
3. **A slow subscriber is told.** When a subscriber's queue overflows, its last
   frame is `stream.lagged` and the subscription ends. The client reads changes
   from its applied cursor and subscribes again.
4. **Deleted means gone.** A tombstone carries the message identity and the
   erasure state only: no text, content, revision, reaction or receipt.
5. **No key material.** Content in the read model has no media key slot, no
   manifest read capability and no revision entropy. Media is opened through
   the object reader.

## Requests

All three shapes use the local bus reader `message.read`, domain `message`. The selectors are mutually exclusive.

| Shape | Body | Response |
|---|---|---|
| Page | `{"conversation_id", "read_model": true, "limit"?, "before_order_key"?}` | `MessageViewPage` |
| Changes | `{"conversation_id", "after_sequence", "limit"?}` | `MessageChanges` |
| Single message | `{"conversation_id", "message_id"}` | `MessageDetail` |

`limit` is 1..=100 and defaults to 100. A response is at most 768 KiB encoded;
a batch that would exceed it is shortened and reports that more remains.

Agent-host uses the single-message shape through `message.read` for incoming
prompts and again before sending an output. It requires this schema, the exact
conversation and message identifiers, `state = content`, `kind = message`, and
`is_own = false`. It resolves the sender by `author.account_anchor`; device
labels alone do not identify an author. Generated mention entities identify the
agent's own account anchor. Committed `message.received` events supply lookup identifiers and verified author
metadata; message content still comes from `message.read`. MLS group posts do
not use this model: they arrive as `group.event {kind: post}` carrying the
history row, and are read with `group.refresh` and `group.history`.

### Notification and preview authors

`message.received` exposes `message.author`.
Conversation directory rows expose `preview.author` when a preview exists.
Both use the same author shape as `message.read`:

```json
{"account_anchor":"...","device_id":"...","device_epoch":1,"ai_flag":null}
```

The author is the original authenticated logical event's author, including for
group messages, self-sent copies, bridge replies, and messages later edited by
another device. It is never inferred from the current conversation peer or a
bridge frame. The SDK checks the stored original event identity against the
message identifier and conversation before exposing it.

`ai_flag` is `true` for an agent verified by current signed custody, `false` for
a verified human, and `null` when the class is unknown. An unavailable original
author is represented by `author: null`. Unsupported and deleted notification
placeholders, and unsupported previews, carry no author (`null`). No preview
remains `preview: null`. The conversation row's peer classification is a
separate fact and must not stand in for the preview author's classification.

`rf` exposes the same shapes:

```sh
rf dm list --account A --conversation C [--limit N] [--before '<next_before JSON>']
rf dm list --account A --conversation C --after-seq SEQ [--limit N]
rf dm list --account A --conversation C --message ID
rf dm read ...    # same flags; first asks the daemon to pull and commit deliveries
rf group refresh --account A [--group-id G]            # pull new group posts
rf group history --account A --group-id G [--limit N]   # group history rows
```

`rf dm list` never contacts the network. `rf dm read` syncs first and then
prints the same durable response; the sync response itself is not printed.
Group posts use the group history row shape of `group.history`, not
`MessageDetail`.

`message.receive` keeps returning its in-memory delivery page (`entries`,
`decrypted_messages`). That page is a volatile hint: it is cut at 64 entries and
is empty after a restart. On the unified path its response also names the
durable reader (`"durable_reader": "message.read"`) and the journal head
(`snapshot_sequence`). A client of this contract never renders from that page.

## MessageView

```json
{
  "id": "<base64url, 32 bytes>",
  "conversation_id": "…",
  "author": {"account_anchor": "…", "device_id": "…", "device_epoch": 1},
  "device_sequence": "00000000000000000007",
  "hlc_ms": 1731434000000,
  "hlc_logical": 0,
  "journal_sequence": 42,
  "is_own": false,
  "state": "content",
  "kind": "message",
  "text": "hello",
  "content": { "…": "generated Content JSON, as in MessageUpdate" },
  "unsupported": null,
  "erasure": null,
  "revision": 0,
  "edited": false,
  "reactions": [{"token": "👍", "count": 1}],
  "receipts": [{"device_id": "…", "principal_commitment": "…", "state": "read",
                "delivered_at": 1731434001, "read_at": 1731434002}]
}
```

| Field | Meaning |
|---|---|
| `id` | Identifier of the original immutable event. Stable across edits and deletion. |
| `author`, `device_sequence`, `hlc_ms`, `hlc_logical`, `group_id` | Original event identity. `device_sequence` is a zero-padded 20-digit decimal string (it can exceed 2^53), so string order equals numeric order. The pair (`hlc_ms`, `hlc_logical`) orders display; `hlc_ms` stays below 2^53 and `hlc_logical` is the 16-bit counter. |
| `journal_sequence` | Durable sequence of the row's last change. This is the change cursor. |
| `is_own` | True when the local account authored the message. |
| `state` | `content`, `unsupported` or `tombstone`. |
| `kind` | For `content`: `message`, `service`, `surface`, `task`, `call`, `control`, `self_sync`. Otherwise equal to `state`. |
| `text` | Text of a `message`; null for every other kind and state. |
| `content` | Typed public content in force (after edits). Null unless `state` is `content`. |
| `unsupported` | `{layer, kind, raw_length, reason}` when `state` is `unsupported`. |
| `erasure` | `{scope, tombstone_id}` when `state` is `tombstone`; `scope` is `local`, `everyone` or `unspecified`. |
| `revision`, `edited` | Highest applied edit revision; `edited` is `revision > 0`. Only the content in force is kept; earlier bodies are erased. |
| `reactions` | Visible reaction tokens with counts, ordered by token. |
| `receipts` | Per-device delivery and read state of an own message. |

Edits, reactions, receipts and deletes are not rows. They change the state of
their target row and advance its `journal_sequence`. Typing is never a row and
never appears in any response of this contract.

### Unsupported kinds

A message of a kind or layer this build cannot render is kept and shown as a
placeholder: `state` = `unsupported`, with `content` and `text` null. A client
renders a neutral line such as "This message needs a newer version" and must
not guess at the body. When a later build can decode it, the row changes to
`content` and its `journal_sequence` advances.

## MessageViewPage

```json
{"schema": "ramflux.message.read_model.v1", "conversation_id": "…",
 "messages": [MessageView], "next_before": {EventIdentity} | null,
 "snapshot_sequence": 42}
```

`messages` is newest first. Pass `next_before` unchanged as `before_order_key`
for the next older page; null means the beginning of history was reached.
`snapshot_sequence` is the journal head the page was read at: a client that
opens a conversation with a page starts following changes from it.

## MessageChanges

```json
{"schema": "ramflux.message.read_model.v1", "conversation_id": "…",
 "changes": [MessageView], "next_after": 42, "more": false,
 "snapshot_sequence": 42}
```

`changes` holds each row changed after `after_sequence`, oldest change first,
in its current state. Apply by replacing the cached row with the same `id`.
Then call again with `after_sequence = next_after` while `more` is true.

`after_sequence = 0` asks for the whole conversation in change order. Any other
cursor must lie inside the retained journal.

## MessageDetail

```json
{"schema": "ramflux.message.read_model.v1", "message": MessageView,
 "snapshot_sequence": 42}
```

## Events

A client subscribes with `bus.subscribe`
(`{"topics": [...], "since_seq": <cursor>}`); see `docs/event_stream.md`. The
journal sequence of that stream and `journal_sequence` of this contract are the
same number space, so the read-model cursor is also the subscription cursor.

| Frame | Meaning | Client action |
|---|---|---|
| `message.schema.updated` (durable, `seq` = journal sequence) | Body `{"update": MessageUpdate}`: one row changed. `update.journal_sequence` equals `seq`. | Read changes after the applied cursor, or apply the update and keep `seq` as the cursor. |
| `state.changed` (durable account notice) | Some account state was committed. | Read changes after the applied cursor. |
| `message.transient` (`seq` = 0) | Live indicator such as typing. Never stored, never replayed, may be dropped under load. | Update the indicator; let it expire. |
| `stream.lagged` | The subscriber's queue overflowed. This is the final frame of the subscription. | Read changes after the applied cursor, then subscribe again from it. |
| error `resync_required` on subscribe | The cursor is pruned or ahead of the journal. | Drop the cache, read a page, subscribe from its `snapshot_sequence`. |

`stream.lagged` has the body
`{"last_delivered_seq": <number or null>, "dropped_frame_id"?, "dropped_topic"?}`.
The journal tail reports the last delivered sequence. The account notice path
does not track a position and reports null with the identifier and topic of
the frame it could not queue. In both cases the client's own applied cursor is
authoritative, and no committed message is lost: it stays in the durable store.

## Errors

Failures use the shared typed error
`{"code", "name", "message", "details"}`. The codes a reader can meet:

| Code | Name | When | Client action |
|---|---|---|---|
| 1 | `invalid_argument` | Bad limit, malformed id or cursor, exclusive selectors combined. | Fix the request. |
| 5 | `schema_reset_required` | The store predates the active generation. | Run the profile reset. |
| 6 | `resync_required` | The change cursor is pruned or ahead of the journal (`details`: `cursor`, `floor`, `head`). | Drop the cache, read a page, follow from its `snapshot_sequence`. |
| 9 | `target_not_found` | No such message in the conversation. | Remove the row. |
| 11 | `payload_too_large` | One row alone exceeds the response cap. | Read it with the single-message shape. |
| 16 | `internal` | Storage or decoding failure. | Report; do not retry in a loop. |

## Client loop

1. Read a page; render it; remember `snapshot_sequence` as the cursor.
2. Subscribe.
3. On `state.changed` or `stream.lagged`: read changes after the cursor until
   `more` is false, replace rows by `id`, store `next_after` as the cursor. After
   `stream.lagged`, subscribe again.
4. On `resync_required`: discard the cache and start at step 1.
