# MLS SDK methods

Direct messages. The first send to a peer establishes one MLS group and fans the Welcome only after the orderer's merge. A lost race deletes only the losing group. While an identity change is pending, `conversation.send` with that same operation id returns `identity_change_pending` and does not send. `contact.trust.accept_change` records the acceptance and does not send; the client sends again with a new operation id. `conversation.security` reports the group's phase, epoch, and members. A sibling device that holds a Welcome from a peer its primary has not yet accepted reports `{state: awaiting_primary_consent, peer, parked, epoch: 0, members: []}`; when the primary's consent arrives through own-device sync the parked Welcomes are replayed at once and the state becomes `ok`. `account.status` carries `welcomes_parked{parked, cap, dropped}`; `dropped` counts Welcomes refused at the 100-row cap. The event `conversation.welcome_state` has body `{state: awaiting_primary_consent|joined|cap_reached, peer?, parked, cap, dropped?}`.

## 1. Methods

Tier is always 1000. `group_id` is 32 bytes, hex or base64url as the rest of the SDK already emits; clients treat it as an opaque string. Limits default to 50 and reject above 200.

| Method | Request | Result | Errors |
|---|---|---|---|
| `group.create` | `{name, tier: 1000, approval: bool}` | `{group_id, invite: {invite_id, link, max_uses, uses_left, expires_at}}` | `tier_unavailable{allowed:[1000]}`, `host_unreachable` |
| `group.list` | `{cursor?, limit?}` | `{groups[info row], cursor?}` order `last_activity_at` desc, then `group_id` | — |
| `group.info` | `{group_id}` | one info row; a left or removed account also gets `state: left\|removed` | `not_member{group_id}` only when this account has no local row |
| `group.members` | `{group_id, cursor?, limit?}` | `{rows[{anchor, display, display_source, role, ai_flag, devices: string[], is_me}], cursor?}` | `not_member` |
| `group.invite.create` | `{group_id, max_uses?: 100, ttl_s?: 604800}` | `{invite_id, link, max_uses, uses_left, expires_at}` | `not_member`, `rate_limited`, `host_unreachable` |
| `group.invite.revoke` | `{group_id, invite_id}` | `{state: revoked}` | `unknown_invite`, `not_member` |
| `group.invite.list` | `{group_id}` | `{invites[{invite_id, link, max_uses, uses_left: null, expires_at, revoked}]}` | `not_member` |
| `group.join` | `{link}` | `{state: joined, group_id}` · `{state: pending, request_id, reason, expires_at}` · `{state: refused, reason, params}` | `host_unreachable` |
| `group.join.pending` | `{}` | `{requests[{request_id, group_id, host_node, reason, requested_at, expires_at}]}` | — |
| `group.join.cancel` | `{request_id}` | `{state: pending\|cancelled, request_id}` · `{state: joined, group_id}` · `{state: refused, group_id, reason, params}` | `request_not_found`, `operation_conflict`, `host_unreachable` |
| `group.requests.list` | `{group_id, cursor?, limit?}` | `{requests[{request_id, anchor, display, display_source, ai_flag, requested_at, expires_at}], cursor?}` | `not_admin` |
| `group.requests.approve` | `{group_id, request_id}` | `{state: pending, log_seq: 0}` or `{state: committed, log_seq}` after local application | `not_admin`, `request_not_found`, `request_decided`, `group_full{leaf_cap}`, `paced{retry_at}`, `rate_limited` |
| `group.requests.decline` | `{group_id, request_id}` | `{state: declined, delivery: stored, expires_at}` | `not_admin`, `request_not_found`, `request_decided{state}`, `authority_conflict`, `host_unreachable`, `group_dissolved` |
| `group.send` | `{group_id, text?, media?:MediaRef[], prepares?:[{prepare_id}], card_json?, reply_to?, mentions?}` | `{post_id, state, params}` | `not_member`, `too_large{max_bytes}`, `attachment_too_large{max_bytes: 4294967296}`, `too_many_attachments{max: 16}`, `rejoin_needed{reason}`, `rate_limited`, shared attachment refusals |
| `attachment.prepare.begin` | group variant `{operation_id, kind:"group", group_id, file_name, mime, path?}` | existing prepare handle, generation and 512-KiB chunk contract | current membership, authority, local-path and shared attachment checks |
| `attachment.import.begin` | group variant `{group_id, post_id, index}` | existing import handle; use shared status/read/finish/cancel | `not_member`, `expired`, `attachment_revoked`, shared attachment refusals |
| `group.history` | `{group_id, after_log_seq? \| before_log_seq?, limit?}` | `{posts[history row], floor_log_seq, last_log_seq, more}`; a left or removed account also gets `state: left\|removed` and only rows through that log position | `not_member` only when this account has no local row |
| `group.refresh` | `{group_id?}` | `{groups[{group_id, last_log_seq, new_posts}]}` | `host_unreachable`, `not_member` |
| `group.mark_read` | `{group_id, log_seq}` | `{read_log_seq, unread, unread_mentions}` | `not_member` |
| `group.message.delete` | `{group_id, post_id}` | `{post_id, state: deleted, log_seq}` or `{post_id, state: queued \| delayed_privacy, params}` | `message_not_found`, `not_author`, `rate_limited` |
| `group.leave` | `{group_id}` | `{state: left}` | `owner_must_transfer`, `not_member` |
| `group.member.remove` | `{group_id, anchor}` | `{state: committed, log_seq}` | `not_admin`, `owner_protected`, `paced`, `rate_limited` |
| `group.member.ban` | `{group_id, anchor}` | `{state: committed, log_seq}` | `not_admin`, `owner_protected`, `member_not_found`, `too_many_devices{max:100}`, `ban_capacity`, `policy_not_ready`, `group_dissolved` |
| `group.member.unban` | `{group_id, anchor}` | `{state: applied, log_seq}` or `{state: unchanged}` | `not_admin`, `policy_not_ready`, `group_dissolved` |
| `group.bans.list` | `{group_id, cursor?, limit?}` | `{rows[{anchor, display, display_source, ai_flag, banned_at, by}], cursor?}` | `not_admin`, `policy_not_ready`, `group_dissolved` |
| `group.role.set` | `{group_id, anchor, role: admin \| member}` | `{state: committed, log_seq, appended_at}` | `not_admin{required: owner}` for promotion, `not_admin{required: admin}` for demotion, `owner_protected`, `paced` |
| `group.avatar.set` | `{group_id, image: prepare_id}` | `{state: applied, log_seq, avatar: {avatar_id, updated_at}}` | `not_admin`, `avatar_too_large`, `avatar_invalid_image`, `settings_conflict`, prepare ownership/expiry errors |
| `group.avatar.clear` | `{group_id}` | `{state: applied, log_seq, avatar: null}` | `not_admin`, `not_member`, `settings_conflict` |
| `group.avatar.get` | `{group_id}` | `{avatar: {avatar_id, updated_at}, path}` or `{avatar: null, path: null}` | `not_member`, membership/policy gate errors |
| `group.settings.set` | `{group_id, name?, approval?, push?}` | name/approval: `{state: applied, log_seq}`; push only: `{state: applied}` | `not_admin` (name/approval only), `settings_conflict`, `paced`, `not_member` |
| `group.catch_up` | `{group_id, skip?: bool}` | `{state: running \| idle, done, total}` or `{state: rejoining}` | `not_member`, `rate_limited` |
| `group.void` | `{group_id, log_seq}` | `{state: voided, epoch}` | `not_admin`, `void_not_head{head_log_seq}` |

`group.read` is removed. Call `group.refresh`. `group.sender_key.export`, `group.sender_key.import`, `group.invitations.list`, `group.invitation.accept`, `group.invitation.decline`, `group.member.add`, `group.member.kick`, and `group.name.set` stay removed.

`media` uses the same generated protobuf JSON `MediaRef[]` as direct messages: camelCase fields, base64 byte fields and decimal strings for UInt64 fields. Both group key-slot arrays are empty; the SDK resolves the native opaque capability from its sealed local journal. A caller cannot transplant a direct-message reference or another group's reference. Prefer streamed `prepares` when metadata would exceed the 1-MiB request limit. Media and prepares are mutually exclusive; `text` may caption either file form. Text-only and `card_json` posts remain mutually exclusive. Every file send requires a top-level frame `operation_id`; retrying that operation retains its post identity, upload generation and audience. Inline file bytes are refused. Each file may contain 4,294,967,296 plaintext bytes and a post may contain 16 files.

`devices` on a member row is `string[]`; the count is the array length. `mentions` is at most 50 anchors; an anchor outside the roster is dropped. `push` is `mentions_replies` (default) | `all` | `none`. Any member may set this device-only preference without a commit. `name` and `approval` require an admin and do commit.

Invite create: an admin or the owner; any other member gets `not_admin`. It is signed on an ident session and spends no commit token. List and revoke show only invites this account created. `uses_left` on a stored invite is null. Records are device-local.

`group.join` accepts the opaque link or `ramflux://group/join?l=` plus that link percent-encoded. Clients do not parse the opaque part. The prefix is the OS deep link.

There is no `account.profile.set`. The local display name is the existing `profile.update`, or `username.mutate` with a profile change. After either succeeds, the SDK posts `state profile` into each group whose copy differs, at most once per group per 10 minutes.

## Hosted agent membership

The account holder calls `agent.group.join {agent_id, invite}` on the owner's local account; `agent_id` is the hosted agent's local account ID. The daemon checks the stored custodian, account/app locks and agent lifecycle, then runs the existing group join on that agent. Join requires a top-level stable `operation_id` and a future `deadline_ms` no more than 30 seconds ahead. Membership must be observed through the agent's group read/event paths.

For this owner-only entry point, the inviter is the authenticated custodian handing the link to the host, not the creator of the link. `group_inviters: owner|contacts|open` admits that custodian. `allowlist` requires the custodian's public anchor in `allowed_humans`; an empty allowlist returns typed `group_invite_forbidden`. Non-custodians receive `owner_required`. `agent.group.leave {agent_id, group_id}` uses the same owner/account/lifecycle checks but ignores invitation policy; retired or unusable agents remain refused.

## 2. Info row

`{group_id, name, tier, members, leaves, agents, approval, my_role, host_node, push, catch_up{state: idle|running|rejoining, done, total}, privacy_delay: null | {send_after: ms|null}, quota{post, commit}, pending_requests, head_commit_log_seq, last_log_seq, last_activity_at, unread, unread_mentions, read_log_seq, last_post?, warnings[{code, params}]}`

`quota.post` and `quota.commit` are `{limit, remaining, first_day, resets_at?}`. `privacy_delay: null` means under 50 leaves. `{send_after: null}` means the delay applies and a send now goes at once. `{send_after: t}` means a send now waits until `t`.

`roster_ready` is `false`, with `owner: null`, while this device holds no verified roster, for example a fresh joiner before the first encrypted snapshot arrives or a list row whose owner cannot be verified; `group.list` still returns every other row, and clients reload on the `settings` event that fires when the snapshot installs. `group.members` and owner operations return the retryable `not_ready` until then, never an unverified roster.

`unread` counts posts by others with `log_seq > read_log_seq` and state `visible`. `unread_mentions` counts those that mention me or reply to me. `last_post` is `{log_seq, kind, author, snippet, appended_at}` with `snippet` at most 100 characters, text only, otherwise null. `read_log_seq` is device-local and monotonic. A lower `group.mark_read` is ignored.

`pending_requests` is the count of unexpired requests in the latest successful admin-only snapshot, or null when unavailable or this device is not an admin. `head_commit_log_seq` is the current log head only when it is an applied, verified commit, otherwise null; it is not the most recent commit before later posts.

`my_role` is `owner` | `admin` | `member`. `members` is the roster count. `leaves` is the leaf count. `agents` is the count of rows with `ai_flag: true`.

## 3. Display

`author.display`, `group.members[].display`, and `group.requests.list[].display` use the viewer's contact name when the anchor is a contact, otherwise `self_name`, otherwise null. `display_source` is `contact`, `self`, or null. `is_me` uses the local profile name and `display_source: self`. No directory fetch and no home-node profile fetch.

`self_name` is UTF-8, NFC, at most 64 bytes after normalisation. C0, C1, U+202A–U+202E, and U+2066–U+2069 are removed. Empty after cleaning is absent. Clearing the local name sends an empty `self_name` in the signed encrypted profile post and removes the optional roster name. Clears use the same ten-minute rate limit and coalescing as renames. It is set in the join roster entry and replaced by a later `state profile` post from the same P. A post signed by another P is dropped. It is not a leaf credential.

## 4. History row

Common: `log_seq`, `appended_at`, `kind`.

| kind | Fields |
|---|---|
| `text` \| `attachment` \| `card` | `post_id, author{anchor, display, display_source, ai_flag, is_me}, body, reply_to?, mentions[], attachments?[{attachment_id, name, mime, size, thumb, state: available\|expired}], state: visible\|deleted\|undecryptable` |
| `membership` | `changes[{change: joined\|left\|removed\|banned\|unbanned\|role_changed\|device_added\|device_removed, anchor, display, display_source, ai_flag, is_me, role?}], by?` |
| `settings` | `name?, approval?, by` — no `push` |
| `void` | `voided_log_seq, epoch, by` |

`role_changed` is persisted in `group.history` as a `membership` service row with the Admin log entry's `log_seq` and `appended_at`, the change row `{change: role_changed, anchor, display, display_source, ai_flag, is_me, role: admin|member|owner}` and Author `by`, and is also emitted as a `group.event` membership event. An owner transfer is one row with two changes: the previous owner becomes `admin`, the new owner `owner`, and `by` is the previous owner.

A ban removes all current leaves of one verified anchor in a single ordinary MLS commit, with a maximum of100 devices. The committer cannot remove its own leaf; a non-owner administrator must ask another administrator to ban its own anchor. Its authenticated Ban ground produces one `banned` change for that anchor before roster pruning, including on the removed device. The encrypted policy binds retained host receipts to original credential chains; fresh pseudonyms do not bypass admission. A complete policy snapshot is required before admission or sending. Unban revokes every active opaque identifier for the anchor in an ordered admin State entry and produces `unbanned`; it does not add a member or erase history. The host stores only pseudonyms and random identifiers, never the anchor.

`by` is an Author `{anchor, display, display_source, ai_flag, is_me}`. It is omitted when the committer is the subject (`left`, own `device_added` / `device_removed`, `joined` by `own_device` / `rejoin`) or only the automatic admitter. It is present for `removed`, `banned`, `unbanned`, `role_changed`, approval-on `joined`, `settings`, and `void`. Service rows have no `author`.

Own unsent posts sit after the appended rows on the newest page, and on an `after_log_seq` page whose `more` is false. They are `{log_seq: null, appended_at: null, post_id, kind, author, body, reply_to?, mentions[], state: pending, send{state, params}}`. `rate_limited` and `failed` are not stored.

`more` means more rows in the requested direction. A group leaves `group.list` when this device's leaf leaves. `group.send` then returns `not_member`. `group.info` and `group.history` stay local: they return the stored snapshot and the rows through the leave or removal log position, with `state: left` or `state: removed`, and they do not open a network read. `not_member` remains only when no local group row exists. A ban is `state: removed` on this account.

## 5. Send states

| state | params |
|---|---|
| `sent` | `{log_seq}` |
| `uploading` | `{}` |
| `queued` | `{reason: catching_up \| host_unreachable \| fetching_tokens}` |
| `delayed_privacy` | `{send_after, delay_s}` |
| `rate_limited` | `{bucket: post\|commit\|open, limit, remaining: 0, first_day, resets_at?}` (non-send errors may carry `bucket: gateway`, see below) |
| `failed` | `{reason: not_member\|bad_request\|unauthorized\|attachment_expired\|attachment_revoked\|layout_invalid}` |

`post_state` carries `log_seq` on the envelope only when `state` is `sent`. Groups under 50 leaves never return `delayed_privacy`. A `rate_limited` send from a spent wallet bucket or host quota is not stored and not retried. A refusal by the gateway's per-source operation gate is not a quota: the submission stays retained (same operation id) and is reported as `queued` (`catching_up`) until maintenance resubmits it after the window. Operations other than sends that the gateway gate refuses fail with `rate_limited` and `details {bucket: "gateway", retry_after_s: 60}`. A send refused for any final reason (quota, host refusal, seal error) leaves no row and no outbox; a queued row that meets a final refusal becomes `failed` with a `post_state` event and is never resent. A second send while a submission is retained or a replay is running is stored as a queued row and sent in order. `open` is its own bucket and is not reported as `post`. `resets_at` stays optional: when it is absent the GUI shows no countdown. File sends add the three attachment failure reasons in the table; private failed intents remain fenced and are absent from the unsent timeline. Retryable authority or network failures retain their typed errors or queued state. `queued.reason` is `catching_up`, `host_unreachable`, or `fetching_tokens`; waiting for reconciled metadata or grant retirement uses `catching_up`. `fetching_tokens` is the token-epoch refresh (`token_epoch_stale`). Connection failures are chosen by error type. The SDK does not classify them by matching error text.

## 6. Join refusals

`link_invalid` · `invite_expired{expired_at}` · `invite_invalid` · `group_full{leaf_cap: 3000}` · `queue_full` · `request_expired{expired_at}` · `already_member{group_id}` · `rate_limited{retry_after_s}`.

`join_key_stale` is not a GUI value. The SDK re-seals by itself, at most three times, then `rate_limited{retry_after_s: 10}`. That 10 seconds is the reseal cap. A host `retry_at_ms` is reported as `retry_after_s` when the reply has one. A host rate limit with no `retry_at_ms`, and a full local pending list, omit the countdown. `invite_unknown`, `invite_used_up`, and `invite_revoked` are not returned; the host's single `invite_invalid` covers them. Revoke of an invite this device does not have is `unknown_invite`, not `invite_invalid`. Pending reason is only `awaiting_member_online`. That means any eligible online member, and that member may be an admin. `awaiting_admin` is not produced. The GUI must not treat the pending reason as proof that the group is waiting on an admin. `group_id` is always present on a join result. At most 100 local pending joins.

`group.requests.decline` returns `delivery: stored` after the host stores its signed decision and encrypted refusal; this confirms storage, not delivery. The joiner verifies the nonce-bound signed winner and private admin signature before reporting `declined`. Cancellation racing an Add follows the signed winner; only winning cancellation may report `cancelled` or the locally verified advisory reason `banned`. Missing responses/timeouts remain pending, with one durable terminal journal identity across restart. All Add routes bind the exact pending nonce. `group.join`, `group.join.cancel` and `group.requests.decline` require frame `operation_id` and `deadline_ms`. Manual and automatic admission verify the request's device chain and stable anchor against complete local policy; a fresh P/invite does not bypass it. Ban evidence travels only inside the uniform generic private note and never finalizes a refusal by itself.

## 7. Warnings

`host_ip_visible{host_node}` · `admission_needs_online` · `fork_alarm{head_n}` · `undecryptable{count, from_log_seq}` · `rejoin_needed{reason: pruned|gate_rejected|apply_failed|welcome_expired|state_lost}` · `head_commit_rejected{log_seq}` · `host_unusual{kind: late_roll|late_reply}`.

A non-admin commit that adds a waiting joiner is a gate refusal. Honest members do not raise `fork_alarm` for it.

## 8. Event `group.event`

Bus envelope `{seq, at, group_id, kind, …}`. Dedupe `(group_id, log_seq)` for appended rows, `post_id` for an unsent post. The engine payload stays nested.

| kind | Payload |
|---|---|
| `post` | `post: {history row}`; the row's type is `post.kind` |
| `post_state` | envelope `post_id, state, params`, and `log_seq` only when `sent` |
| `mutation_refused` | `body: {post_id, operation_id, reason}`; a retained edit/reaction definitively refused by the host |
| `post_deleted` | envelope `post_id, post_log_seq, log_seq` |
| `membership` | `body: {changes[], by?}` |
| `settings` | `body: {name?, approval?, by}` |
| `void` | `body: {voided_log_seq, epoch, by}` |
| `pending_join` | `body: {request_id, anchor, display, display_source, ai_flag, requested_at, expires_at}` |
| `join_result` | `body: {request_id, group_id, state: joined\|refused, reason?, params?}` |
| `catch_up` | `body: {state, done, total}` |
| `warning` | `body: {code, params, cleared}` |
| `read` | envelope `read_log_seq, unread, unread_mentions` |

Removed event names: `group.changed`, `group.invitation`, `group.message.received`, `group.state.conflict`, `group.state.delivery_failed`.

## 9. Error codes

A group business refusal keeps `frame.error.code` and uses one body, `{reason_code, details}`. The code-specific fields live only under `details`. The old top-level parameter object is not also written. Field checks stay `ValidationFailed` / `InvalidArgument`. Protocol, verify, and storage failures stay their own errors. A deadline or a connection failure (`Transport`, node timeout, node unreachable, or a gateway session that was rejected or not established) is `host_unreachable`. The SDK does not decide that by matching error text. `group.join` keeps the same classification on `{state: refused}` and does not replace it with `internal`.

`not_member{group_id}` · `not_admin{required: admin|owner}` · `banned{}` · `owner_protected` · `member_not_found` · `too_many_devices{max:100}` · `ban_capacity` · `policy_not_ready` · `tier_unavailable{allowed}` · `group_full{leaf_cap}` · `paced{retry_at}` · `rate_limited{bucket, retry_after_s?}` · `rejoin_needed{reason}` · `too_large{max_bytes}` · `attachment_too_large{max_bytes}` · `too_many_attachments{max}` · `host_unreachable{retry_after_s?}` · `unknown_invite{}` · `request_not_found` · `message_not_found` · `not_author` · `void_not_head{head_log_seq}`. `group.invite.revoke` has no `not_admin`. `paced.retry_at` and `rate_limited.retry_after_s` are omitted when the host reply or the call has no real time. A missing numeric field is omitted rather than sent as 0. `not_admin.required` is `owner` for promotion and `admin` for demotion and the other admin checks. It is not the host status word.

Promotion to `admin` requires the owner. Demotion to `member` still allows an admin. The owner cannot leave the group (`group.leave` returns `owner_must_transfer`); the owner can transfer ownership with `group.owner.transfer` and dissolve the group with `group.dissolve`. `owner_protected` is returned only when an admin action (remove, ban, role change) targets the owner. A member leaving is not the owner dissolving the group.

`contact.trust` fires only when a username resolve sees the same name on a new anchor. Recovery and pairing do not fire it. `contact.verify` still requires the expected CAS. There is no safety-number advanced fallback that drops that input. Native capabilities: `conversation.security` is `conversation`, `contact.trust.accept_change` is `contact`, and `contact.verify` stays `contact.verify.cas`.

`group.bans.list` is admin-only and served from local state only (the encrypted ban index, the roster and the `banned` history rows); it makes no host call. Rows are the active bans, newest first (stable order: ban log sequence descending, then anchor); `cursor` is the anchor of the last row of the page and `limit` is 1..=200 (default 50). An unbanned anchor does not appear. `banned_at` is the `appended_at` of the `banned` membership row at the ban's log sequence; it is `null` when that row is not stored on this device (the row is outside the 30-day service-row retention, below the device's log floor, or this device never applied that entry). `display`, `display_source` and `ai_flag` come from the viewer's contact name, else from that `banned` row; without the row they are `null`, `null` and `false`. `by` is the banning admin in the member shape used by history authors (`anchor, display, display_source, ai_flag, is_me`); if that pseudonym is no longer on the roster it is the same placeholder history uses for an unresolved author (`anchor: ""`, `display: null`).

MLS groups are not in `conversation.directory`, `conversation.list` or `surface.list`. A client builds its chat list by merging `group.list` rows with the direct-message conversation list. Group pushes are content-free wakes (a route hint only, no account, roster or text): on a wake call `group.refresh` and read `last_post.snippet`. `conversation.disappearing.*` and `conversation.mute` do not apply to groups; the per-group device-local control is `group.settings.set{push}`.

## Group lifecycle integration

Call `group.refresh` on foreground and on a positively identified group wake. The SDK also polls pending Welcomes and receives growth notices on its existing anonymous member sockets. DM wakes do not open group sessions. `group.catch_up` replays retained entries without producing commits; `skip: true` reports `rejoining` only after a rejoin request was accepted. `join_result` events name the local request and group.

Group files use the shared native relay upload and importer. A fresh random read seed belongs to one post; its 16 file grants and one metadata grant have an opaque Ed25519 audience. The relay receives no member roster or group id. An MLS-encrypted locator of at most 32 KiB points to one encrypted metadata bundle of at most 1 MiB, bound to the group, post and actual envelope epoch. The bundle carries the file keys, native manifests and source-signed capabilities. It commits before the post. An epoch retry reconciles acceptance and replaces metadata without re-encrypting file payloads. Unknown acceptance retains the original intent rather than granting a replacement audience.

History and events expose attachment ids and verified metadata only. History reads remain local: a page queues bounded hints for missing metadata, which the existing background poller fetches and publishes as verified post updates. Import checks the current group state after asynchronous work and before reads or export; leave, removal and closure fence local handles. Deletion and cancellation durably queue native grant retirement. Revocation cannot erase copies already obtained by a recipient. Source failure remains an availability error; it never fabricates expiry. The host retains only MLS blobs, Welcomes and state, with no media bucket or attachment token.

Cross-node opaque reads use the existing admitted federation transport with matching signed `attachment-read.v1` advertisements and negotiation. The source router uses its configured `RAMFLUX_RELAY_ATTACHMENT_ENDPOINT`; calls carry a single bounded hop budget and independently verified source authority. Account/device identities are omitted from relay reader requests. No peer-supplied URL selects a relay.

The CLI uses `rf group send --account ACCOUNT --group-id GROUP --attach PATH --operation-id ID` (repeat `--attach` up to 16 times), or `--prepare ID`. `rf attachment import --account ACCOUNT --group-id GROUP --post-id POST --index N --output PATH` uses the same verified staging and export flow as direct messages.

The host `welcome.get` reply is `commit_seq u64, blob_ref[32], total u32, bytes u64, var genesis, te u32`. Genesis is verified against the invited group id before the joiner obtains its first anonymous-session token. Replay starts strictly after `commit_seq`.

Pairing schedules `mls::group::schedule_own_device_add(client, account, new_device)` on the approving device. Lost-state recovery schedules `schedule_own_sibling_replacement`. The target must mint and retain its own group KeyPackage private state; the sponsor submits its public package and the same-anchor member proof. The pairing lane owns that cross-device handoff. Until its caller lands, debug builds expose the group-side exchange driver through local-bus methods `debug.mls.group.device_schedule`, `debug.mls.group.device_prepare`, and `debug.mls.group.device_submit`; ordinary builds return `debug_disabled`. These driver methods are absent from the native method manifest.

A stale-token refusal includes current `te`; the SDK drops obsolete unspent tokens and retries issuance once. This lets a retained member reach the read/pruned/rejoin path after a long offline interval without using a DM session.

Reconnecting a group member socket. The SDK keeps the leaf-bound Open proof (nonce and spent token) of each group in the account store, and the gateway keeps the approved session for it in memory, so a reconnect of the same transport path does not spend another Open token. The gateway ends a retained session at the first of: 6 hours after its creation (absolute cap), 15 minutes after its last transport detached, or a re-attach after the group's token epoch moved (no grace: after a revoke roll the host grants none, and the gateway cannot tell roll kinds apart). A retained session therefore never survives a roll while detached; if the host's status cannot be read when it re-attaches, the gateway refuses it as `token_epoch_stale` and the client opens afresh. A session that stays attached is not closed by a roll, as before retained sessions existed (known, pre-existing exposure: a removed member's already attached session keeps `status`, `read`, `blob.get` and log-growth notices until its transport ends or the 6 hour cap; it cannot submit, because the host checks the token epoch there, and its log entries are encrypted to epochs it has left). The SDK drops every proof when the default network changes, on revocation, sign-out (an unlocked account only) and leave, so a new network path carries a fresh, unlinkable token. Remaining property: while reconnects come less than 15 minutes apart on one path, the gateway can link them to one session for up to 6 hours (same nonce and token digest, independent of source address); the host never sees more than one `open`. Shortening the cap to 1 hour would cost 24 Opens per group per day, the whole daily quota, so the cap stays at 6 hours (4 Opens per group per day). The client paces group (re)opens of the background poll to about 2 per second per process and backs a group off for 30 to 60 s after a gateway `rate_limited` or `busy`; explicit user actions never wait behind that queue. After a gateway rejection the client may reissue one Open per group every 3 minutes (20 per hour), plus one extra per hour when several of the account's groups are rejected together (a gateway restart).

Group events are committed to the account journal and sent to every live connection bound to that account, independent of its topic list. Socket connections bind through an admitted account call; native connections use their active account subscription generation. App-lock fences still apply. Live fan-out and journal replay share bounded per-connection duplicate suppression; a full queue reports `stream.lagged` so the client can resume from the journal.

For account subscriptions, `group.event` always follows the account journal in order, even if omitted from the topic list. Live group fan-out is used only for account-bound connections without an active journal follower. This keeps new live events from overtaking replay.

In-log roster credentials carry the required v2 device certificate, signed with the existing MLS leaf-certificate signer over the group pseudonym. Both admission and snapshot display verify this binding and the pure device chain; a copied public chain cannot be rebound to a different pseudonym.

Group service rows (`membership`, `settings`, `void`) share the history cursor and preserve their original `log_seq` and `appended_at`. Their projection and pending journal publication are committed with the applied entry. Message and service rows use the same paging direction; pending sends appear after the newest retained rows, and on the final forward page. Replaying an already applied entry does not append a second service row. Applying a new service row prunes service projections older than the protocol's thirty-day retention window; there is no lifetime service-row count quota.

Pending-request times are host receipt and expiry times in milliseconds, not the observer's first poll time. The `join.pending` host reply carries `requested_at u64, expires_at u64` after each row's sealed roster; the SDK and host must update together. There is no older reply format fallback. Pending request events use the host pseudonym-based request id; `join_result` names the joiner's local request id.

Warning events are state transitions. A changed active warning includes its parameters and `cleared: false`; removing it emits the previous parameters with `cleared: true`. `fork_alarm.params.head_n` is the log index at which two different host-signed heads were verified; a membership gate refusal is not a fork proof. DM security and device-change rows derive `ai_flag` from the admitted device chain, and device-change events name the actual affected scope's hex conversation id, including after recovery.

## Ownership and terminal lifecycle

`group.owner.transfer` accepts `{group_id,to}` and returns `{state:"committed",log_seq,epoch,owner:{anchor,device_id},previous_owner:{anchor,device_id}}`, or `{state:"unchanged",owner}` when the selected leaf already holds ownership. For an online handover, set `to` to `ACCOUNT_ANCHOR/DEVICE_ID` to choose an enrolled, non-revoked, non-agent leaf of your own account. An account-only `to` naming your own account selects the requesting device, including when a sibling forwards the request. An account-only foreign anchor selects an existing active non-agent member as before. The prior owner becomes admin. The current owner device signs one ordinary MLS Update commit with its own leaf key; no key is copied. A sibling forwards a typed account-private request to that device; an offline owner leaves the request queued with `owner_device_unavailable`, and the caller retries the same operation ID. Read the `owner.device_id` in group status and the transfer result to identify the device holding ownership. Hand over first, then remove the old device. An offline lost owner device cannot complete a handover; account recovery or revocation alone does not move group ownership.

`group.dissolve` accepts `{group_id}` and returns `{state:"dissolved",log_seq}` after the signed final State and local projection are durable. `group.info` and list rows include `state`, `owner`, and `dissolved_at_log_seq`. Dissolved groups retain read-only history; mutation methods return `group_dissolved`. An owner calling `group.leave` receives `owner_must_transfer`.

Both methods and `group.role.set` require account-scoped frame `operation_id` and an absolute `deadline_ms` within 30 seconds when first submitted. A retry uses the same full method/body; changed input returns `operation_conflict`. An ambiguous timeout remains pending until its accepted log entry is reconciled. Role changes occupy actual Admin log entries without advancing the MLS epoch; history and journal use the verified subject and author at that exact authority prefix. Terminal history uses `kind:"dissolved"` with the verified `by` author, or the narrowly scoped unattributed form under Retained closure attribution below.

The own-device debug exchange has a target-signing step: the target calls `device_prepare`, the sponsor calls `device_submit` to return an augmented `roster` with `state: needs_target_signature`, and the target calls `device_prepare` again with that `roster` to receive `join_request`. The sponsor then calls `device_submit` with the signed `join_request` and the original public package/roster. The target retains the reply secret and signs the final sealed-request digest; the sponsor never obtains its leaf secret. Existing scheduled-job checks still apply.

Every successful pending-result poll includes the complete fixed 4096-slot active-ID set and fresh poll binding. Generic notes have one fixed HPKE width and cannot terminate a request. Ban evidence requires independent credential/receipt and complete-set verification before cancellation is requested. Notes and cancellation intent are private non-terminal phases; pending and KeyPackage state survive until the signed winner is resolved. Retained host outcome records share the two 1000-row queue budgets and expire after seven days; a missing outcome beyond retention is an availability error, never an inferred refusal.

### Retained closure attribution

After verifying a retained terminal certificate, a device may lack the final owner's
private identity binding because it missed membership/ownership updates before log
pruning. Only in this case, dissolved `group.info` and list rows use `owner:null`
and `closer_reason:"closer_unverified"`; the `dissolved` journal/history row uses
`by:null` with the same typed reason. Clients render an unattributed closure.
Verified bindings keep the full owner and Author fields. Active-group owner,
role and transfer attribution remains mandatory; storage, decoding and proof errors
remain errors. No other member, fabricated identity or public pseudonym substitutes
for the closer. Other roster-dependent fields remain the last verified local
projection, not a recovered membership snapshot.

Closure recovery verifies the host head and entry binding, genesis-rooted final
authority and owner signature. A missed ban prefix keeps existing private evidence
but is marked incomplete; all dissolved mutation/media gates remain closed.
This contract does not add a new live Commit/Add validity exception.

### Queued group approvals

`group.requests.approve` records a durable, idempotent approval for the exact request nonce and hash. It returns `{"state":"pending","log_seq":0}` while admission is queued; `committed` carries the real log sequence only once that commit has been applied on the approving device. Repeating approval does not create another admission. Approved pending requests disappear from `group.requests.list`, which remains the desk of requests awaiting a decision. The approving device receives the existing `group.event` membership change when the batch commits.

Declining an approved request before commit records a durable withdrawal before sending the existing private decline operation. A withdrawn request cannot be approved again or selected locally. If an admission has already won at the host, the immutable joined receipt wins and decline reports `request_decided` with `joined`; it does not remove a member. Otherwise the existing refusal wins and the remaining approved requests can be admitted in another batch. After a request reaches a verified terminal outcome, that exact host-signed receipt durably supersedes its deferred inspection note; no note is posted after terminal. Still-pending notes retain their per-request retry and BanEvidence verification.

Admission fills according to the committing device's remaining daily Commit allowance: immediately at 75% or more, up to 60 seconds at 50–75%, and up to 300 seconds below 50%. The oldest locally ready request starts the window; an explicit approval starts readiness on the approving admin device. Polling, election slots and host communication add latency. A full 32-entry batch may proceed immediately. Each admission also budgets its State, Welcome, snapshot and any blob upload, keeping four Commit tokens for management. An unfunded device yields its election slots; an open group's funded members may commit in their own slots. Approval-group Invite commits still require an approving admin.

Funding waits keep the existing pending response and durable approval; they do not refuse the request. Admission resumes after allowance replenishes if the request is still live and authorized. Optional private inspection notes have a uniform initial five-minute deferral and yield to a ready admission queue, so waiting does not consume that queue's admission funding. Their existing verification and terminal-receipt supersession rules remain in force.

### Post edits

`group.message.edit {group_id, post_id, text, expected_revision}` edits a sent text post
owned by the authenticated member (including their paired devices). Original posts
have revision 1. `expected_revision` is the revision read from `group.history`;
success returns `{post_id, state:"edited", revision, edited_at, log_seq}`. Stale bases
return the same typed `edit_conflict` as DM edits. Deleted, unknown, unsent and
non-text posts are refused. Text is UTF-8, at most 65,491 bytes (the remainder of the
64 KiB encrypted post frame). An edit spends one post token.

Edits are ordinary encrypted posts with typed application content. All devices apply
edits in host-log order, only from the target author and at exactly the next revision.
Unknown/deleted targets and invalid or unauthorized edits are dropped and recorded;
there is no pending-target queue. History rows expose `revision` and nullable
`edited_at` (host append time in milliseconds). The group event stream emits
`{kind:"post_edited", group_id, body:{post_id,text,revision,edited_at,log_seq}}`.
Definitively refused edits/reactions discard their sealed outbox and pending mutation
atomically. They cannot be applied by a later retry. An uncertain submission returns
`queued`; a definitive refusal during maintenance emits
`{kind:"mutation_refused", group_id, body:{post_id,operation_id,reason}}`.
Refused retained posts become `failed` with a `post_state` event; unrelated queued
posts remain eligible to send. Gateway gates and uncertain transport outcomes retain
their original sealed bytes.
Old builds ignore edit frames and keep displaying the original post. No host or
protobuf change is required. An accepted edit whose ordered projection is still
pending remains in the durable outbox or reports a retryable refusal; refresh/history
gives the eventual state. Before submission, privacy holds return a `delayed_privacy`
error with `{send_after,retryable:true}` details, and catch-up holds return a `queued`
error with `{detail:"catch_up",retryable:true}` details. These refusals store no
mutation and spend no post token; retry explicitly after the hold clears. Privacy
holds are never bypassed. A privacy refusal stores only an eligibility receipt bound
to this group and the exact encoded mutation digest (including kind, target and
revision/content), never queued mutation content. The same request retried at or
after its deadline can claim that receipt once, before taking a post token. A newer
Roll can extend the common privacy floor; a retry never redraws U or shortens an
existing deadline, including when the group later drops below 50 leaves. Different
mutations require independent holds. Each group has at
most eight live receipts; a ninth returns `queued` with detail
`privacy_hold_capacity`. Receipts expire ten minutes after their first request
(lazily purged on access, never renewed by retry) and are cleared on local
leave/removal. Expired or consumed receipts require a new full hold. Nothing is
auto-sent from these receipts; callers retry explicitly.

An accepted delete returns success even if immediate
ordered replay fails: the local read projection hides it using its accepted
tombstone position, while canonical history still replays earlier edits in order.

CLI: `rf group message edit --account A --group-id G --post-id P --text TEXT
--expected-revision R`.

### Post reactions

`group.message.react {group_id, post_id, token, remove?}` adds a reaction, or removes
it when `remove:true`. Validation is shared with DM: exactly one grapheme and at most
64 UTF-8 bytes. Reactions apply to any sent, non-deleted post. The authenticated
member's account anchor identifies the actor, so paired devices share one reaction
per token. Repeated adds and removals have set semantics; every transmitted operation
spends a post token. A no-op add or remove returns `{post_id,state:"reacted",token,
remove,changed:false,reactions}` without a log sequence, transmission or token spend.
The edit refusal rules also apply to reactions. Unknown/deleted targets are dropped
on receipt and recorded.

There are at most 32 distinct tokens and 256 member-token pairs per post. A new add at
capacity is refused (`reaction_capacity` locally; `mutation_refused` with that reason
if a concurrent append consumes the last slot). Removing or repeating an existing
reaction remains possible at capacity. Deletes clear the set. History post rows
include `reactions:[{token,count,mine,by:[account_anchor,...]}]`, ordered by token.
`by` contains at most 32 sorted account anchors; `count` and `mine` use the full set.
`mine` is the same on all devices of the reacting account.

Success returns `{post_id,state:"reacted",token,remove,reactions,log_seq}`. Group
events use `{kind:"reaction",group_id,body:{post_id,token,remove,actor,log_seq,reactions}}`
plus the stream's common `at` field. `actor` is an authenticated account anchor;
`reactions` is the receiver's current summary. Original post events carry
`reactions:[]`. Reactions do not advance the text revision or change `edited_at`.
Old builds ignore reaction frames and display no reactions or synthetic post.

CLI: `rf group message react --account A --group-id G --post-id P --token TOKEN
[--remove]`.

### Group avatar and settings bootstrap

The `group.info` response and each `group.list` row include `avatar: null` or
`avatar: {avatar_id, updated_at}`. `avatar_id` is the unpadded base64url BLAKE3
of the sanitized PNG; `updated_at` is the setting device's Unix time in milliseconds.
`group.avatar.get` returns an account-local PNG path. Clients should reload that path
on a settings event. A missing picture returns null fields.

For `group.avatar.set`, first finish an account-owned `attachment.prepare.*` file
prepare with `kind: "group"`, the same `group_id`, and MIME `image/png`. The method
reads the accepted local prepare without uploading it as an attachment. Input and
sanitized PNG output are each capped at **40960 bytes**; images must be static,
square, and 64 through 512 pixels. The client downscales larger images. Errors use
`avatar_too_large` for byte overflow and `avatar_invalid_image` for invalid PNGs.
Only an admin can set or clear the picture. An ordinary member is refused locally
before a network refresh or submission.

The existing `group.event` with `kind: "settings"` includes `body.avatar` (including
null on clear), `body.name`, `body.approval`, and `body.by`. Attribution normally uses
the verified member display row. When the original signer has left before a new
member joins, `by` may instead be `{pseudonym: "<base64url signing public key>"}`.
Avatars are stored in encrypted admin settings State, never in a public profile or
node blob. Policy snapshots carry the original host receipt, admin envelope signature,
and plaintext commitment so a joiner or new device recovers the current name and
picture without a rename. This also works when an ordinary member forwards the
snapshot. Previously applied settings sequences never regress. As with roster
snapshot delivery, a bootstrap requires an honest online member; a malicious
snapshot sender can withhold settings that the joiner cannot decrypt in an older MLS
epoch. A newer settings entry successfully applied from the retained log takes
precedence over an older snapshot proof. A snapshot without settings preserves
known name and approval. An omitted or stale bootstrap proof cannot establish
which inaccessible pre-join revision was latest; there is no authenticated latest
settings pointer on the host. An honest online member remains necessary for
bootstrap completeness. A subsequent newer valid proof or live State replaces a
stale bootstrap view without requiring intermediate revisions.

Apply uses the highest valid host-log settings sequence, independently on every
device. Senders read their local settings sequence, catch up before submission,
and return `settings_conflict` if that sequence changed during catch-up. Clients
can refresh and retry. A change accepted after this final check has a small race
window: host-log ordering resolves it with last-writer-wins. Both callers can
succeed; all devices converge to the last valid document. Complete documents carry
no base sequence and no receiver-side conflict chain. Unusable settings or proof
content, binding, signature, base64, count, or image is logged and dropped while
replay advances; storage failures remain retryable errors.

Names must be nonempty after trimming, at most 256 UTF-8 bytes, and contain no
control characters. The original owner roster State carries additive name and
approval fields. Its admission still runs through the regular roster installer;
creation does not submit another State or spend another commit token.

Cache writes use a private temporary file and atomic rename, and unchanged bytes
are not rewritten. The cache contains the locally sanitized PNG. Its encoding can
differ across SDK versions; `avatar_id` identifies the sender PNG in the signed
document. Received input stays capped at40960 bytes; shared image decode/dimension
and output-memory bounds remain, without a version-dependent40960-byte check on
re-encoding. Leave, removal, dissolution and account erase purge stored settings
and plaintext cache. Account lock/sign-out remove only the plaintext cache;
encrypted settings and their proof stay inside the encrypted account store.
Cache cleanup errors warn and do not abort lock, sign-out or erase. Account erase
already removes account database/object/segment payloads and custody; it does not
wipe the shared daemon data root.
