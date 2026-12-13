# Agent host

`ramflux-agent-host` is an ordinary native headless participant. rfd retains authority
keys and performs normal authenticated message delivery. On first start the host may
consume the daemon-generated one-use provisioning bundle; it never receives a recovery
phrase, master key, branch key, human credential, or grant confirmation. Rules match
trimmed whole messages exactly and return one text reply or one bounded
surface batch.
The host supports deterministic rules and PRX dialogue through a private bridge or the console API.

The live native human owner creates an agent through `agent.create` and its primary-device
approval flow in an unlocked owner session documented in `docs/local_bus_account_creation.md`.
Add the resulting principal as
a contact through normal rfd flows. The host verifies self identity
kind before acting. Native status checks the local branch's message authorization against
the current persisted custody record, independently of
the display device list, which always includes the active device. Conversation
membership and device authorization are checked again
before every output. Direct-message replies resolve the projected sender principal
inside that conversation and prepare one durable delivery for every current device
from that principal's directory entry, with one logical message ID and distinct
per-device envelope and operation IDs; device display names cannot select a different principal. Surface output uses `surface.send`, the author `surface.resync` RPC and typed protocol
builders. The rule engine sends no task/tool/approval operations; the PRX bridge uses
the signed task and grant flow described below.

The host does not handle group conversations: a group conversation is skipped and never
receives output. It never obtains primary authority
or retries a refused intent after restart.

## Managed lifecycle

Start rfd with its existing `--prx-state-dir` option, or the explicit `--prx-base-url`,
`--prx-token-file` and `--prx-workspace` options. Put `ramflux-agent-host` on the daemon's PATH. Completing
`agent.create` automatically starts one host per local, active, enabled agent while its
owner and agent accounts are unlocked. No hand-written participant config or credential
export is required. `rf prx bootstrap --via-bus` attaches a newly installed runtime
to the participant launcher and existing account actors without restarting rfd.
Default-state `rf prx bootstrap` also attaches the runtime to the running daemon.
An explicit `--state-dir` is a standalone install; start rfd with matching runtime flags. PRX must derive its bridge instances from enabled named-agent bindings.

rfd writes `<data-root>/custody_accounts/<account-id>/agent_host/config.json` mode 0600 and keeps the
directory mode 0700. The managed bridge checkpoint is `bridge-state.json` in that directory, also mode 0600.
Changing engines uses a fresh provider-bound checkpoint.
Config contains the bus socket, account ID, checkpoint path and engine settings; it
contains no passphrase, bearer, signing key or provider key. The daemon reads the
anchor-derived named agent over the existing HTTP admin client and sets `rf_account_id`
with that read's `If-Match` revision. It preserves the full persona, policy and hierarchy.
Each account connects to `workspace/ramflux/run/<first16_hex_sha256(utf8(account_id))>.sock`
beside the PRX state directory. Overlong or invalid full socket paths are refused with
`host_socket_path_refused` and a workspace-shortening diagnostic. It waits for a same-user mode 0600 socket before spawning.
The host creates `agent_host/bridge-objects/<sha256(account_id)>` at mode 0700
beside the checkpoint and passes it to PRX in `bridge.hello.object_dir`.
Its ancestors follow the PRX runtime ownership policy: no group/other-writable
ancestors, except root-owned sticky system temporary directories. Before connecting,
the host sweeps unreferenced exchange and pending files; durable attachment references
survive restart. Cleanup uses directory-relative operations, never follows links, and
refuses startup if it cannot complete within its bounded cleanup budget.
Managed agent/account removal stops and reaps the child, then erases the enclosing
native account tree, including both object directories. PRX never removes them.
`engine.bridge.workspace_dir` names PRX's actual workspace. Startup refuses either
workspace/object-directory containment direction with `BridgeWorkspaceOverlap`.
The managed launcher performs the same check before spawn and exposes
`host_workspace_overlap` through its host status reason code.
There is exactly one selected engine per host; managed hosts use the bridge.

Binding probes run asynchronously with a 15-second deadline, at most one per hosted
account and four active probes per daemon, and check again every five seconds. A recorded binding that is later cleared,
changed, disabled or retired stops its child; reconciliation does not undo that operator
action. A new local account for the same custody-derived agent name can replace the old
binding. PRX retains the old account's data until explicit `agent_removed` erasure.
An agent update restarts only its changed PRX bridge instance. Hosts reconnect and send hello
with backoff on the same account path; a missing socket never selects the HTTP engine.
Native agent deletion and local account removal erase these files with the custody tree.

On Linux and macOS, rfd unlocks the agent through its existing device-wrapped database
key and platform vault. Restart reopens only eligible accounts that were not explicitly
locked; an explicit lock removes the device wrap and still requires normal authenticated
unlock. The supervised host never imports or reads that credential. This avoids the
standalone Linux host's unsupported credential-vault path.

Locking either the owner or agent stops its host before acknowledgement; retirement,
deletion, rebind/branch fences and disabled agents are removed by lifecycle reconciliation.
Crashes retry with 1, 2, 4, 8, 16, 32, then at most 60 seconds of backoff; a run lasting
60 seconds resets the failure count. `daemon.status` and `agent.host.manage` responses
include `agent_hosts` with account, owner, PID, running/backoff state and a fixed failure
code. These fields describe child process state, not model or network readiness.
The daemon admits at most 64 managed hosts; additional eligible accounts wait for a slot.

rfd retains the child's stdin as a liveness pipe. EOF stops a supervised host even if
the daemon exits unexpectedly. Graceful stop attempts bounded live-run cancellation;
the daemon forcibly kills and reaps a child that misses its stop deadline. The managed
host uses `--supervised`; do not combine it with a provisioning bundle or start a second
manual host for the same account.

## Standalone rule host

Copy `example.json` and set the socket, account and durable state paths. Create the
state directory with mode 0700. Use persistent local storage for the state path when
resuming across machine restarts. The example uses a runtime directory for an ephemeral
demo; moving to persistent storage is an operator choice.

```sh
install -d -m 700 "$HOME/.local/state/ramflux-agent"
cargo run -p ramflux-agent-host -- \
  --config /path/to/agent.json \
  --provisioning-bundle /private/path/agent.bundle
```

The first successful import stores the data passphrase in the operator Mac Keychain,
removes the bundle, and unlocks the rfd account. Later starts need only `--config`.
For this manual mode, use the existing owner-attended agent-creation and one-shot
`account.export_agent_credentials` flow in the linked account-creation documentation.
The owner account must remain unlocked for export. Linux standalone provisioning still
requires a supported credential-vault provider; managed hosts use daemon-owned unlock
instead. Integration tests compile the explicit
`--itest-memory-vault` alternative, which is volatile and unavailable in production.

## PRX engine

PRX can provide the model and tool-execution layer while rfd remains responsible for identity,
membership, signed delivery, and human approval evidence. The desktop finds or starts PRX.
`rf prx bootstrap` reads `<state>/runtime.json`. When that file is stale or missing it runs
`prx init --provider <id> --from-stdin`, `prx token issue --out <state>/owner.token`, and
`prx service install --user --yes`, then starts the user service.

The provider key is the passphrase of keychain account `prx-provider:<id>` (service `ramflux`).
When that entry is absent, bootstrap reads one key from standard input, stores it, and writes
it to `prx init` on a private pipe. The key is not an argument, an environment variable, or a
log line.

```sh
rf prx bootstrap --provider <id> --model <model>
rf prx status
```

`rf prx status` prints the runtime path, `api_base`, pid, and `started_at`. It does not print
the token. Point the agent host at the printed `api_base` and at `<state>/owner.token`.
`rf daemon start --prx-state-dir <state>` does the same when the runtime is already fresh.
It does not install or start PRX. The explicit `--prx-base-url`, `--prx-token-file` and `--prx-workspace` combination
attaches an existing loopback runtime. The workspace must already exist and is independent
of the token file location. These options are not combined with `--prx-state-dir`.

Do not put the bearer in the agent configuration. Select PRX instead of `rules` with an
`engine.prx` object:

```json
{
  "socket": "/private/path/to/rfd.sock",
  "state_file": "/private/path/to/agent-state.json",
  "account_id": "agent-account",
  "engine": {
    "prx": {
      "base_url": "http://localhost:16830/",
      "token_file": "/private/path/to/prx.token",
      "session_scope": "per_conversation",
      "request_timeout_s": 30,
      "turn_timeout_s": 120,
      "approval_timeout_s": 600,
      "max_in_flight_per_conversation": 1
    }
  }
}
```

For native headless account provisioning and the one-shot bundle flow, see
[local-bus account creation](../../docs/local_bus_account_creation.md).
After the account is provisioned and unlocked, launch with the PRX configuration above.
The bundle and the PRX bearer are separate credentials and neither belongs in the checkpoint.

Each Ramflux conversation owns one persisted PRX session and at most one detached job. A second
message while a job or human decision is pending receives `engine_busy`; it is not forwarded or
queued. Busy hints do not admit another provider turn.
Replies are
final text, not streamed. PRX tool access is scoped in PRX configuration, including
`[autonomy.scopes]`, `[tool_tiering]`, and `exposed_tools`; the agent host does not broaden it.
When PRX requests approval, the host fetches the authoritative PRX approval
view and creates a conversation task with a fresh high-risk grant request binding its tool,
redacted arguments summary, effect, call digest and decision ID. Model-written reply text never
supplies the consent label. Only the human's signed task decision is sent back to PRX. Standing
grants never approve a fresh supervised PRX decision. The approval deadline is PRX's
`pending_expires_at`, capped by `approval_timeout_s` (default 600 seconds). If PRX omits the expiry,
that configuration bound is the fallback. An unavailable decision after a signed human resolution
fails its task and returns a typed reply while other conversations continue. At expiry the host
declines PRX and attempts a failed task update. The existing signed task rules prohibit an agent
from clearing an unaccepted proposal or unresolved human step: if that update is refused, the host
records the refusal, retires the bridge, and returns `approval_timeout` while the signed task
remains available for human resolution. It never retries a permanently refused update in a
host-wide loop. A resumed turn can request another fresh human decision.

After PRX confirms an approval, transient resume failures retry only the resume request, never
the single-use approval POST. The shared core retry policy bounds this to three attempts with
100/200 ms backoff; each attempt retains the configured HTTP timeout. Permanent resume refusals
or exhausted retries retire the approval with `approval_unavailable`. Restoring state caps job
and approval deadlines to their configured remaining maxima without extending expired work.

PRX owns autonomy, tool allowlists, concurrency and cost limits. The host has no
supervised/full setting and forwards every authenticated PRX approval request to its owner.
Ordinary SDK authorization and decision correlation still apply.

Every detached job, including a resumed job, has a persisted wall-clock deadline set by
`turn_timeout_s` (default 120 seconds). At expiry the host cancels the job, returns
`engine_turn_timeout`, fails any resumed task, and frees the conversation after handling the
result. `request_timeout_s` separately bounds individual HTTP requests. Removing conversation
access, locking the account, or revoking the local device cancels jobs, best-effort revokes pending
PRX decisions, and removes local session mappings. PRX's console API exposes no session deletion
endpoint, so remote console history remains under PRX's retention policy.

The HTTP dialogue engine removes PRX `[IMAGE:path]` markers and does not transfer attachments;
use the bridge engine below for file messages. Externally streamed HTTP turns are not available. PRX network
failures are silent with one log per 60-second window. A message whose submission fails while PRX
is unavailable is dropped after the host advances its cursor; it is not retried automatically.
Other terminal failures produce one short typed reply. The owner-only token file is read at
startup, is never checkpointed, and is never included in diagnostics. The bearer is an owner-wide
PRX credential, including access to other `/api/*` controls; keep it on the agent's own operating
system account and private volume. PRX autonomy and tool scopes define execution authority; a prompt header is only context and conveys no
permission. Headers include only the bounded sender display label, chat kind and mention flag,
never group member lists.

For remote rfd, supply an operator-managed authenticated Unix-socket forward, such as
OpenSSH StreamLocal forwarding, as `socket`. The host speaks the existing local bus;
it does not expose an unauthenticated TCP listener or manage remote credentials.
Do not run a second host with a different checkpoint against the same account.
An exclusive lock prevents two hosts sharing one checkpoint.

The checkpoint is atomically replaced, fsynced and written mode 0600. It contains an
account/device binding, applied journal sequence, bounded PRX session/job/task
metadata when enabled, and at most one prepared output batch. It never contains the PRX bearer.
A batch includes plaintext output: protect the directory.
The host stores the entire batch before sending with stable operation/message IDs,
so a lost response can reuse rfd's durable receipt. Each completed step is checkpointed
before the next begins. After successful delivery it checkpoints the cursor and
clears that output. A revoked membership discards pending output rather than sending.

Subscription cursor jumps are legal for filtered topics. A retention gap reloads the
current conversation snapshot and resumes at the new journal head. Unavailable
historical commands are not synthesized from message history. Fresh startup similarly
starts at the current head. A pending prepared output still recovers after a gap if
current authorization allows it. Reconnection resumes from the last applied cursor.

The host applies no local reply interval or lifetime conversation quota.
`max_pending_turns` (default 128) bounds active provider work and the idle session cache.
An idle mapping can be evicted and reopened using the same deterministic caller key;
PRX retains the conversation history. If every slot has active work, the host returns
`engine_busy` and queues no additional turn.
Config is capped at 64 KiB, rules at 64, input/reply text at the SDK 256 KiB limit, and
checkpoint at 64 MiB. Provider-specific request limits still apply. The SDK bounds individual wire frames and its event queue. RPCs and event
subscriptions use separate bounded SDK connections, so a lagged event stream does not
cancel the RPCs needed to apply its queued prefix before cursor replay.

`EngineProvider` receives approved conversation text and returns typed `Intent`s:
`ReplyText`, `CreateSurface`, `StreamAppend`, `PatchSurface`, and `CloseSurface`.
All protocol events are encoded with `SurfaceSendRequest` and the existing A2UI
commands; version/hash checks and signed transport remain in rfd. A surface batch
has at most 96 outputs with one surface identity. Plain text remains one reply.
Normal input content and rfd response bodies are never logged.

A rule may add a `surface` object (see `example.json`). `chunk_bytes` is 256–4096
(default 512); UTF-8 boundaries are preserved, with at most 64 chunks and exactly
one final chunk. The final fallback is patched using the authoritative protocol
BLAKE3 hash. A plain streamed reply closes when complete. Up to 16 `choices` declare
normal surface action IDs/labels. They are conversational choices, never grants.

On `surface.changed`, the host explicitly reads the selected accepted action and
current snapshot. It requires the account to be the recorded author and creator
executor, and the action to be `actionable`. Replica terminals never execute mirrored
actions. The rule patches a result block and fallback, clears actions and optionally
closes (default `close_on_action: true`). It never appends to a finalized reply block.
The host trusts rfd's accepted action provenance; it still parses original action
bytes through `from_wire_bytes` and checks surface/conversation bindings.

A conflicting result is rebuilt from a fresh `surface.get` with a new request ID;
the old patch/hash is not resent. At most two rebuilds are allowed. Persistent
conflicts retire that output with a typed last_refusal, advance its event cursor,
and leave the host available for later events. Restart does not submit that rejected
result again. If a result patch was accepted before a stale close refusal, the rule
rederives only the missing close from the retained accepted action and matching
result/fallback, even though the action is no longer actionable. An interrupted successful batch
reuses its exact pending bytes. A conflicting ordinary stream reloads its scoped snapshot and validates its hash.
The prepared target may resume only an unchanged reply whose current text is a
prefix of the target: it appends the missing suffix, finalizes the stream, and
recomputes the fallback patch. Changes to choices or unrelated content stop that
output rather than overwriting newer decisions. At most two rebuilds are allowed.
The complete target is checked against the protocol's whole-snapshot size budget
before its first create, including both reply text and fallback.

Daemon refusal codes are preserved as typed fields; diagnostic text is neither
parsed nor logged. `not_author`, `too_large` and other terminal refusals stop the
batch and persist one bounded `last_refusal` record (conversation, surface and code).
Stale refusals checkpoint the need to reload before doing I/O, so a disconnect or
restart cannot replay a request already known to be stale. Own out-of-sync surface
notifications and interrupted action batches use the existing author resync RPC
with a durable message ID before rederiving from the recovered snapshot. Lost
resync responses retry the same ID. If a completed resync leaves the prepared surface
out of sync, the batch stops with a recorded refusal rather than sending another
resync in a loop. Older checkpoints without prepared target
metadata remain readable; stale legacy streams stop instead of guessing a target.

Handled action IDs are scoped and persisted as a FIFO of the most recent 2048 IDs.
This cache is an optimization: rfd's actionable/action_already_used checks remain
the authoritative replay guard. Directory lookups scan pages of at most 100 rows
and 1 MiB per page without retaining the whole directory (a 10,000-cursor ceiling and cycle detection bound a corrupt pager).
Prepared output bodies are bounded to 256 KiB so an individual output cannot exhaust checkpoint space.

Surface actions and resync notifications revalidate current author, executor and
actionability immediately. A peer losing
its devices, a stale executor notification, an unusable surface or an invalid provider
output records a typed last_refusal and advances the cursor. Lost transport replies
retain the exact durable pending request and reconnect. Only loss of the host's own
identity/authorization or unrecoverable checkpoint I/O stops the running host.
Configuration rejects unsafe reply and choice-label text before connecting. Fresh/gap startup does not synthesize commands from old snapshots;
only already prepared work resumes. The host has no automatic executor takeover. Its PRX adapter
uses only the bounded provider and approval operations described below.

Run unit/fake-bus tests with `cargo test -p ramflux-agent-host`. Native `account.status`
requires a Live networking state (and no networking refusal reason when supplied), an
unlocked local account, an unfenced authority, and a verified headless self identity.
The companion integration
suite provides five native realnet slices under `tests::agent_v3_native`: k5a DM
reply and bundle consumption, k5a2 agent surfaces,
k2b receiver-side surface refusals and streaming, and k3b single-device task approval.
The k5a slice checks exact reply counts across process restart and a fresh
post-restart command and verified attribution.
Its volatile test vault restarts against the still-unlocked daemon; production restart
uses the persistent operator Keychain. The legacy k3b retains second-device convergence until native pairing exists.
Run realnet slices on a container host; unit tests do not establish realnet acceptance.

Malformed read-model fields are permanent typed refusals, never transport retries.
Connection failures, explicit Unavailable/Busy/DeadlineExceeded refusals and gateway
authentication races with a valid local identity reconnect the host. Per-poll validation failures are recorded without abandoning the
event stream; an unchanged poll refusal does not rewrite the checkpoint. Confirmed
identity loss stops the host. An `Unauthenticated` refusal on another
method rechecks `account.status`, `device.list` and the self identity directory. A
valid identity makes the original operation retryable. Only terminal identity or
storage errors from revalidation stop the host; other recheck errors stay retryable. This check never automatically resends the original operation. The first poll waits one interval. A connection-level
stream gap triggers reconnect before account filtering. Foreign-account, non-event and
unsequenced data frames are logged without consuming an account cursor. Error logs
contain only fixed error classes and field names, never field values or reply bodies.

Reconnect failures use a process-owned exponential delay of 1, 2, 4, 8, 16, 32,
then at most 60 seconds, including repeated gateway authentication races with a
valid local identity. The counter survives socket reconnects. After four failures
stderr includes a persistent retry-status line with the count and delay, without
endpoint paths or response data. An attempt lasting at least 60 seconds resets
the delay to one second; Ctrl-C interrupts both requests and backoff sleeps.

The daemon's typed `AccountNotOpen` refusal confirms that the configured account
is closed, locked or missing and stops the host. The host does not parse diagnostic
messages to infer this condition. `Unauthenticated` (and the compatibility code
`NotAuthenticated`) during startup or reconnect remains retryable: the host backs
off and re-verifies its local identity before resuming work.


## PRX bridge dialogue engine

Select one dialogue engine per agent account. `engine.bridge` connects to the
operator-owned PRX bridge socket; `engine.prx` continues to select the HTTP engine.
An object containing both is rejected. Use a new private checkpoint when changing
providers; checkpoints are provider/account bound and are not migrated.

```json
{
  "socket": "/private/run/rfd.sock",
  "state_file": "/private/agent-host/bridge-state.json",
  "account_id": "agent-account",
  "engine": {
    "bridge": {
      "socket": "/private/prx-workspace/ramflux/run/<account-sha256-prefix16>.sock",
      "workspace_dir": "/private/prx-workspace",
      "authorization": "full"
    }
  },
  "poll_interval_ms": 250
}
```

Bind an enabled named agent record through the authenticated agent-management
API (`rf_account_id`, revision-checked PUT). This binding is the complete bridge
setup; no Ramflux-specific init flag or TOML account list is required.
The PRX daemon creates `<workspace>/ramflux/run/<prefix>.sock`, where `prefix`
is the first 16 lowercase hex characters of SHA-256 over the account ID's UTF-8
bytes. Give the complete path to `engine.bridge.socket`. The host checks the
full encoded path against the native Unix address capacity: 104 bytes on macOS
and 108 on Linux, including the terminator. An overlong path produces a clear
startup error. The daemon opens no socket without an enabled bound agent;
`socket_path` only selects unbound library/test sockets.
PRX listens; the host connects as the same Unix user. The bridge socket must be
owner-only and its immediate parent must be an owner-only directory; symlinks are
rejected. A second-connection refusal stops the host instead of taking over a slot.
The host sends protocol version 1 and `authorization: full`; PRX operator policy can
still constrain effective autonomy. Configuration credentials and RF identity stay
on their existing provisioning paths.

The bridge supports direct and group text, file exchange, progress, task updates
and card intents with one account per process. It forwards group messages only
when the agent is mentioned or replied to, and sends authenticated sender facts.
Media marker prefixes stay inert text. Human approval grants are a separate unit;
unexpected approval requests cancel their turn with a typed refusal. The host does
not fabricate a human decision. Management uses the existing HTTP APIs. Optional
beta HTTP journal sync excludes bridge turns and starts no HTTP dialogue engine.

PRX owns the per-conversation queue and its turn clock. The host has no model-turn
timer, per-conversation busy rejection or `max_pending_turns` count cap for bridge
turns. The physical 8 MiB engine-journal quota stops the host before ACK on exhaustion;
it never silently evicts active work or dedupe receipts. Input/reply
text is bounded by the SDK message limit (256 KiB), not the HTTP engine's former
16 KiB limit. The transport control-frame ceiling is 72 MiB. Files use object references,
streamed size/hash verification and the SDK attachment pipeline. The reference
transport adds no file-size or per-message file-count limit; SDK file admission
limits and PRX tool read limits still apply. The entire
private checkpoint is capped at 64 MiB including exact device-delivery bodies.

The independent socket task journals reply segments before ACK, even while RFD
requests are blocked. Final replies transfer atomically from the engine journal to
the existing exact write-ahead RF output; restarts preserve operation IDs and bytes.
Each `final:true` completes one message, with a separate stable output ordinal;
`turn.status done/failed` ends the turn. Nonfinal segments join the next final message.
`reply.text` supplies timeline text; mirrored stream/final text surfaces are
acknowledged without duplicate messages. Card intents use the existing card path,
while progress and task frames publish activity without ending the turn. A final text wins over a later `bridge_lost` status.
Dedupe receipts remain through terminal retirement plus 24 hours.
Accepted inputs are not resubmitted; uncertain input acknowledgements reuse the same
message/turn/idempotency identity. Reconnect uses 1, 2, 4, 8, 16, 32, then 60 seconds.

The host creates a private per-account object directory under its state parent,
sends `object_dir` in every hello, and checks the complete required peer contract.
The six bridge/account/file capabilities remain required, together with
`bridge_approval_outcome_v1` and `bridge_agent_runtime_v1`. Missing capabilities
refuse startup; the host does not downgrade to an earlier peer contract.
The five optional peer capabilities `bridge_terminal_replay_v1`,
`bridge_admission_dedupe_v1`, `bridge_client_ai_marker_v1`,
`bridge_durable_approvals_v1`, and `bridge_reply_replay_durable_v1` are negotiated
separately. Missing optional names disable those advertised features without
refusing the connection. Without admission dedupe, an uncertain input is not
automatically resent. Accepted inputs are never resent.
This default requires a P6-capable PRX peer; earlier hello schemas are refused,
without an inline fallback. Object frames name a single `object_name`, never
an absolute path. `copy_bridge_object` opens that name relative to the pinned
directory fd without following symlinks, verifies a regular file with the same
owner and declared length, then hashes the bytes as it copies them in bounded
chunks to the attachment pipeline's staging destination. Callers discard staging
on any error and commit only after verification. The reference helper adds no
file-size cap. The attachment unit owns SDK import, inbound object creation and
post-ACK cleanup. Completed file turns release SDK handles and remove journalled
exports and pending files. Account directories are stable across reconnects;
removing old directories after a state-root change or account deletion requires
account-lifecycle coordination and is not an automatic directory sweep.
The host answers every valid PRX request after committing its journal, including
started, thinking, typing and tool events it does not render. A quiet forwarded
turn logs a diagnostic after 240 seconds, including the last unanswered request
ID; this never cancels or expires the turn.

PRX now replays stored frames after a process restart with their original IDs
and idempotency keys. A stored final without a terminal status gets a synthesized
done status. At the pinned P7/P9 peer, an interrupted running turn without a
stored final receives failed `prx_restarted`; the host honours that status. After hello, a
frame for a later input in the same conversation closes an older observed-running
turn whose admission is known at that point as `prx_restarted` if its terminal status is missing.
The host never infers this from ping alone and preserves queued-not-started
inputs and exact retries of unknown admission acknowledgements.
A received `bridge_lost` without a completed final text gives one typed failure;
a completed text suppresses a late `bridge_lost` notice. Accepted input is never
rerun to manufacture missing state. Real-provider and client acceptance must be
measured separately from the fake-peer unit fixtures.

An agent-record write restarts only the account whose bridge inputs changed.
Its running turns receive `agent_updated` before disconnect. The socket returns
at the same configured path with a new inode; the host reconnects and repeats
hello with backoff, preserving accepted input receipts. Terminal JSON-RPC request
IDs and fingerprints are durable, so a live event and its replay have one effect
and both receive results. A changed body under the same ID is refused.
`agent_updated` retires as an interruption without an extra user error. The host
does not infer update causes from a timing window. First binding and last
unbinding do not require a PRX daemon restart.
A missing socket can mean a disabled or unbound agent.

The host advertises `turn_status_provider_waiting_v1`, `bridge_unsolicited_turn_v1`
and `bridge_attachment_refused_v1` inside the hello `capabilities` array, alongside
`bridge_v1` and `bridge_object_ref_v1`. There are no capability flags at the top
level. Provider waiting publishes `agent.progress` with `kind: "typing"`,
`state: "provider_waiting"`, unsigned millisecond `wait_ms` and UTC RFC 3339
`retry_at`; cancellation uses the normal turn control.

The host also advertises `bridge_group_roster_v1` and `bridge_reply_mentions_v1`.
`group.peers` takes `conversation_id`, an optional `limit` (1 to 32, default 32) and
an optional opaque `cursor`, and returns the other agents in that group as `peers`
(`principal_id`, `display_name`, `kind`) with `next_cursor`. A direct chat, a group
this agent is not in, or malformed parameters answer `-32602`; a roster that cannot be
read now answers `-32603`. There is no change notification. `display_name` is chosen
by the peer: it is bounded and stripped of control characters, and is still untrusted.

`reply.text` accepts an optional `mentions` array of at most 8 member anchors in a
group. A malformed list, or one that takes the joined message past 8, answers `-32602`
and leaves the turn open. When the reply is sent, anchors that are not current members
and the agent's own anchor are dropped. A direct chat ignores the field, and so does
`reply.surface`: cards are not delivered to groups. The loop guard counts a mentioned
agent as one hop of that pair's exchange.

An unsolicited peer turn is admitted only after a fresh identity and conversation
membership check through rfd. Peer turn IDs must not use the reserved `m.` input
namespace. Output goes through ordinary signed `conversation.send`, with stable
operation IDs and the conversation's normal notification settings. The verified
agent author classification supplies `author.ai_flag`; PRX cannot set that flag.
No user message or incoming user author is synthesized. Output and file operations
revalidate current membership. Keep the checkpoint across reconnects and restarts.
Peer turns do not take the conversation's user-input queue slot. Interleaved frames
are routed by conversation and turn ID; a frame from another peer turn cannot close
an input turn, and a later input cannot close a peer turn. The unsolicited capability
is declared on every reconnect, including when PRX is replaying queued peer replies.

Attachment refusals publish `agent.progress` with `kind: "attachment"`,
`state: "refused"`, `object_id` and the peer's typed `code`. When available,
`input_message_id` and zero-based `attachment_index` identify the original media
row. Failure activity carries `error_code` and bounded, inert `error_message`;
a failed turn without a final reply also produces that failure note on the normal
message path. A cancelled tool publishes `phase: "cancelled"`. Turn termination
closes remaining tool activity and pending approval cards. Frames arriving after
termination cannot add replies or reopen cards. Activity remains journalled until
rfd acknowledges publication; retries keep their stable source identity.

This pre-v1 checkpoint shape requires a fresh checkpoint for initial deployment
of this revision. There is no checkpoint migration. Do not erase live checkpoints
to recover from a transient connection failure.

Start the same provisioned host with the bridge configuration:

```sh
ramflux-agent-host --config /private/agent-host/bridge.json
```

For first import, append `--provisioning-bundle /private/agent-host/bundle.json`;
use the existing protected credential vault. Keep one host connection per socket.
The bridge config does not accept a second `prx` dialogue engine. For beta HTTP
journal sync, set `engine.bridge.sync` to the existing complete HTTP configuration
(`base_url`, `token_file`, `session_scope`, `request_timeout_s`,
`max_in_flight_per_conversation`, and optional existing PRX settings). This starts
only `/api/sync/ws` journal sync; its conversation timeout and concurrency settings
do not control bridge turns. Without `sync`, no HTTP sync task starts.

Test-account recordings require all of `itest-bridge-tap`,
`RAMFLUX_ITEST_BUILD=1` at compile time, and `RAMFLUX_BRIDGE_TEST_ACCOUNT=1` plus
`RAMFLUX_BRIDGE_FRAME_TAP=/private/test/frames.ndjson` at runtime. The private output
file must not exist; recording is bounded to 256 MiB (three maximum transport frames plus metadata) and redacts token/key fields.
The feature is refused when `RAMFLUX_PRODUCTION_BUILD=1`; production builds do not
include the recorder. Record only explicit test accounts: message text is evidence.
The test-only `RAMFLUX_BRIDGE_CRASH_AT` accepts `before_reply_ack` (after final
text is fsynced) or `after_input_write` (before the admission response). Each exits
with code 91; unset it on restart and preserve the same host checkpoint.
