# ramflux-card

A bounded interpreter for authorized Surface v3 snapshots. ABI **5** consumes
`urn:ramflux:catalog:rf-card:1.0` through the public `ramflux-protocol` resolver.
The sole schema is `ramflux-protocol/catalogs/rf-card-v1.json`; the signed package
binds its digest, ABI, engine, bytecode and host-pinned release floor. There is
one catalog and one renderer path.

## Input and authority

`CardSpec` is the SDK-supplied envelope:

```json
{
  "conversation_id": "conversation",
  "author_principal_id": "own-agent",
  "surface_ref": "surface",
  "signed_version": 1,
  "signed_hash": "<signed snapshot commitment>",
  "render_allowed": true,
  "snapshot": {"surfaceId":"surface", "catalogId":"urn:ramflux:catalog:rf-card:1.0", "fallbackText":"Example", "components":[], "dataModel":{}, "final":[], "closed":false}
}
```

The example documents the shape; an empty component list is not an admitted
surface. `surface_ref` is the snapshot's `surfaceId`. The SDK must authenticate
the conversation and author and set `render_allowed` from the stored open
snapshot. A supplied boolean is not proof of authority. This crate validates the
signed snapshot commitment and protocol state; it has no account registry,
network, signing credentials, approval authority or attachment access. Closure
or loss of `render_allowed` retires an existing session and removes its tree and
host requests. SDK lifecycle/author-retirement wiring belongs to M3.

The parser bounds the envelope at 32 KiB and uses strict I-JSON. Protocol
admission separately bounds signed state at 16 KiB, model at 12 KiB, definitions
at 32, nesting at 16, templates at 16 items/two scopes, expanded instances at
256 and resolved properties at 64 KiB. Static references share memoized reachability,
maximum depth/template depth and a 2048-visit cap. Admission, action validation
and each resolve bound literal expression/read work from the 64 KiB expanded
source cap and depth 16: at most eight walks, 17 recursive levels and 17 enclosing
program evaluations per source byte. Model-computed `formatString` programs also
share a separate 4096-step allowance per expanded instance across admission,
read-closure collection, display and checks; nested programs never renew it.
The aggregate step ceiling is `8 * 17 * 17 * 65536 + 256 * 4096 = 152567808`.
Independent cells therefore do not spend one another's indirect-program allowance.
Within one resolver operation, `formatString` reuses parsed syntax keyed by the
exact program bytes (at most 256 entries / 64 KiB of source). It never caches
model values, scopes, locales, check results or evaluated output; every use still
charges the existing expression steps. Cache misses together may scan at most
`17 * (65536 + 12288) = 1323008` source bytes per operation; exceeding that bound
returns `Limit` before parsing. Cache reclamation does not renew this allowance.
This bounds distinct computed programs as well as repeated model programs.

Expanded JSON bytes are charged before
bound values are cloned or inserted. The SDK passes presentation separately;
peer `theme`, `host`, script and unknown fields are refused.

## Shared evaluation and drafts

The resolver owns graph expansion, input ownership, expressions, checks and
action declarations. Rust resolves display calls before the library runs.
`resolve_for_locale` never fails because a locale tag is unknown. String
catalogs fall back exact tag, then language (Traditional Chinese is not treated
as Simplified), then `zh-TW` / `zh-HK` / `zh-Hant` to `zh-CN` only when the card
ships no Traditional Chinese strings, then `en`. Numbers, dates and plurals use
CLDR (ICU4X 2.1, Unicode-3.0) for `ar`, `de`, `en`, `es`, `fr`, `hi`, `id`,
`it`, `ja`, `ko`, `pt-BR`, `ru`, `tr`, `zh-CN` and `zh-TW`. A language-only tag
uses that launch locale (`zh-Hant` uses `zh-TW`, bare `zh` uses `zh-CN`); any
other tag uses `en`. The resolved tree reports `locale` (string catalog),
`format_locale` (CLDR tag) and `direction` (`rtl` for Arabic, otherwise `ltr`).
Currency symbols stay on the launch table because ICU4X 2.1 has no stable
currency formatter: English USD is `$` and Chinese USD is `US$`. Malformed
dates and unsupported pattern tokens still refuse. Date-only values use
midnight UTC, RFC3339 values retain their encoded offset, and integer
timestamps are Unix milliseconds. Formats are display only; raw values drive
checks and egress. No JS `Intl` or second expression evaluator.

The signed base remains immutable. Session drafts hold at most 32 owned
pointers/4 KiB and are never persisted or sent as model updates. Signed updates
retain only drafts with matching component instance, pointer and base value
whose new constraints accept them. `draft_conflict()` reports discarded drafts.
Tab selection survives by key; Modal presentation and outstanding confirmations
are cancelled on a signed update. Every accepted edit increments `editSeq`.

## Native tree and events

`ramflux.card.tree.v1` is a flat preorder tree with session, signed version/hash,
edit sequence, tree version, root key, nodes, a complete host-slot array, and
`locale`, `format_locale` and `direction`. Mutation batches carry the same three
fields so a locale switch is visible when no node changes.
Keys canonically encode `[component_id, source_instance, route]`; edges are keys.
Every node corresponds to exactly one resolver instance. The library handles
all 20 kinds: Text, Icon, Row, Column, List, Card, Tabs, Modal, Divider, Button,
TextField, CheckBox, ChoicePicker, Slider, DateTimeInput, Image, Approval, Task,
Chart and Table. Structural references and executable declarations are removed
from attrs. Input pointers, action refs, disabled state, errors and accessibility
are runtime-owned. Rust compares the entire library output to its projection;
the library cannot change semantics or introduce CSS, geometry or host chrome.
Native hosts select host theme tokens for kinds/variants.

`ramflux.card.mutations.v1` carries `session`, `previous_version`, `version`,
`signed_version`, `signed_hash`, `edit_seq`, shallow remove/upsert operations and
the complete replacement `host_slots`. Removals are descendants first; upserts
are parents first and detach/reinsert by index. Hosts stage a batch atomically
at the matching session/version or pause interaction and request a reset tree.
Tree/batch transport is bounded at 256 KiB and 512 operations.

Host events contain `token:{session,signedVersion,editSeq,treeVersion,key}` and
`event:{kind,...}`. Kinds are `input{value}`, `activate`, `select_tab{index}`,
`modal_open`, `modal_close`. Only mounted, compatible current controls can act.
Stale tokens return `stale_dropped`. Activation consumes the Button until a
signed update; there is no automatic resend. A submit returns a resolver-selected
action, not success or network dispatch. M3 uses the current resolved surface's
`action_frame` with the exact shown `SurfaceState`, then signs and submits it.
Suspend drops the VM/requests while retaining drafts, surviving tab selection and consumed submits; resume creates a fresh token session identity. `complete_link` accepts an SDK-handled link completion, clears only its local pending slot and re-enables its Button; it performs no browser or authority effect.
Counters never wrap and are bounded to positive safe JSON integers (edit starts
at zero). The C handle remains stable across resume; use the batch session for
event tokens, not the registry handle.

## Host-only requests

`host_slots` replaces the previous array on every commit. Slot ids encode
`[kind,key]`; tokens and request ids fence all callbacks. Replacing/removing a
slot cancels its old work. Hidden tabs and closed Modal content cannot activate
controls or request images. The host retains local Tabs selection and Modal
presentation after its accepted semantic event; signed update/suspend cancels
sheets. Only one sheet may be active, with security sheets taking precedence.

- Approval contains `request_ref` and typed optional `task_binding`. The SDK
  resolves current facts and authority. The host draws facts, Deny and a single
  tap Confirm outside the tree. `request_ref`, explanation and every card field
  are untrusted lookup/display hints, never verified facts. The slot `request_id`
  serializes a runtime token; it is not an SDK-issued approval-record identity.
  M3 must look up its own current request record, derive and display verified
  facts itself, and bind a one-shot reply to both that record and the exact
  current slot/token. Recheck authority immediately before applying the reply;
  stale, missing, mismatched or cancelled records must refuse. Card explanation
  must never appear as verified security-sheet facts. No hold gesture; no
  approval card event.
- Modal contains trigger/content keys. The host owns the trigger affordance,
  sheet, scrim, focus and close/back/Escape. Nested trigger actions never dispatch.
- Link activation yields the canonical ASCII https URL validated by the protocol.
  The host shows that identical full URL, trusted author and privacy notice with
  Cancel and a single tap Open. M3 consumes the request, rechecks authority and
  uses a qualified browser-only handoff; no author event or prefetch.
- Image contains only an attachment selector, description, fit and variant.
  The SDK resolves the selector against the account's object directory before a
  batch leaves it: the object must belong to the card's conversation, match the
  exact manifest digest and not be erased or oversize. The host then receives
  `{"retrieval":"object", object_id, manifest_digest, transfer_state, size, mime}`
  (or `{"retrieval":"unavailable"}`) and reads the bytes through the object read
  APIs. JSON/JS never receive bytes, paths, URLs or data URIs. B owns PNG/JPEG
  header checks and decoding: encoded <=8 MiB, dimension <=4096, <=4,194,304
  pixels/16 MiB RGBA, <=32 MiB decoded per session and one decode in flight, and
  it releases buffers on cancellation/erasure. These decoder behaviors are
  downstream requirements, not runtime proof.

`HostSlotReply` defines the downstream boundary for link and approval slots; the
runtime grants no authority to it. The SDK must consume each confirmation once.
Chart retains independent series/labels/raw integers and requires a complete
native table alternative (up to 32 rows). `kind` is `line`, `bar`, `pie` or
`donut`; at most six series of 32 points. A series `tone` (1..6) selects the host
palette token `chart_1`..`chart_6`; without it the position does. Cards carry no
colour values. Pie and donut take exactly one series with non-negative values.
Table has at most six columns; a column `align` is `start`, `center` or `end`.
Display hints without behaviour: Button `variant` `danger`, CheckBox `variant`
`checkbox`/`toggle`, ChoicePicker option `description` and option `variant`
(`default`/`primary`/`danger`), Task step `detail`. Table keys are unique and rows must be
rectangular. Task is untrusted reported status. Icon accepts bounded named icons
or path data (4 KiB/1024 commands/finite coordinates), never an SVG document.

## Sandbox and packages

QuickJS-NG 0.18.0 / rquickjs 0.15.0 is interpreter-only. The sole bridge is
immutable `__rf_commit`; eval compilation, module loading, network and storage
are absent. The host bootstrap freezes reachable intrinsics before the signed
library loads. Signature/policy checks precede bytecode loading. Trust keys and
rollback floors come from the app release, never the received envelope/package.
Limits remain 32 MiB heap, 256 KiB stack, 50 ms per evaluation, 100 ms/s cumulative,
128 admissions/s, 32 queued events and two resident VMs. These are engine budgets,
not OS/RSS isolation. Failed evaluation preserves the last published data but
makes the VM inactive; hosts must cancel requests. Resume drops a failed VM,
clears old callbacks/sheets, retains consumed submits and drafts, and rebuilds
with a fresh token identity using the same cumulative execution budget.

Clock selection, the wall ceiling and the open phone-performance question are
documented in [card sessions](../../docs/card_session.md).

The offline `card-pack` tool signs the linted `library/form.js` from a 32-byte
Ed25519 seed (`SigningKey::from_bytes`) plus release metadata. The seed is an
operator file and is never committed. The SDK bundles the ABI 5 development
package at release 1:5; its seed was generated outside the repository and removed
after packaging. Only the public verification key is committed. Do not ship that
development key in a release. Production custody is an owner decision: an offline
seed, used only by `card-pack`.

The ABI 4 development key is retired. Its descriptor pin
`56436c14b29b5b4f2b2c4672ffd346a3406ed8f2f4a832487b6a9f68d38cafa9`
(host ABI 4, catalog `rf-card/v1`, release 1:2) is not admitted.
Release 1:3 and its development key are retired. Its descriptor pin
`0b50eae6d66a57455d21b3854e2de6d58da90740bd4303db60d7f427b984792d`
(host ABI 5, catalog digest
`1c0aad5a05bd59bd14faf0750b3bfb778d06fa10bdbba588ca9c0abb5bb35d1b`) is not
admitted. Release 1:4 and its development key are retired. Its descriptor pin
`08d7a320300221428e029c1b170faee9b5c38c13007e9065da44d04d11530391`
(QuickJS-NG 0.16.2 / rquickjs 0.14.0) is not admitted. SDK
`include/card/policy.json` `exact_descriptor_sha256` admits only the release 1:5
descriptor `054c117ce21e1d25fec536b0c1ebc716a550db18d6b5bf400ab7ae11a363c431`
(catalog digest
`3aea60db3411681cf9381f19d1e85c5030847d322b0e29b896efe1ea703913a0`).
ABI 5 requires fresh artifacts; old artifacts fail admission.
`card-render PACKAGE_PREFIX ENVELOPE [UPDATED]`
loads `.qjb`, `.descriptor.json`, `.sig`, `.pub` and the independently pinned
`.policy.json` and prints the actual tree/mount/update batches. It accepts only
local operator files and performs no authentication on their behalf. Production
release-key custody/rotation is an owner release-process decision. C/wasm
callers supply the trust root and policy; this crate cannot establish their
provenance. The SDK must obtain both independently from its authenticated app
release, never from card JSON, the accompanying package, or a downloaded key.
It must pin catalog/engine/ABI and release floors before any unsafe bytecode
load. A valid signature under an attacker-selected key grants no trust; QuickJS
does not validate bytecode. Shipping remains conditional on the owner choosing
production key custody and rotation; fixture/operator keys prove no production
trust-root provisioning.

Native C calls are synchronous/thread-affine; callback JSON is borrowed for the
call and must be copied before posting to UI. The header documents status codes.
C builds require unwind mode (`ffi-release`), with the existing defensive C
boundary retained. Web uses the same Rust core in a dedicated worker. The web
preview maps semantic nodes with text/native controls, stages mutations and
forwards host slots; it does not implement SDK approval/link/image authority or
native Modal sheets. Mobile and desktop hosts are separate modules.

## Host fixtures

`host-fixtures/` publishes one card input and one expected document for every
catalog kind and every `variant` enum. `index.json` lists kind, variant,
fixture and expected path. Trees are `ramflux.card.tree.v1` from
`CardSession::open` against the signed library in
`crates/ramflux-sdk/include/card/`. A catalog variant the runtime refuses has
a `*.refusal.json` instead of a tree. The directory does not specify sizes,
spacing, colors or accessibility chrome.

Locale rows stay `en`. `LOCALE_FIXTURE_HOOK` in `src/bin/card_fixtures/cases.rs`
is where further locales are added after the resolver accepts them. Regenerate
with `cargo run -p ramflux-card --bin card-fixtures -- --write`.

## Validation

Existing parser, keyed-diff, session, signed-library, C bridge and packer tests
were adapted to the replacement contract; no new tests were added. Existing
fixtures now contain authorized ABI-5 envelopes and snapshots, including
Image/Tabs/Modal and nested locale display. `.styles.json` snapshots now contain
host-owned theme tokens, rather than VM style geometry. Security hardening,
bytecode signature/floor and failure-budget regressions remain intact.

Cargo runs on QA through the lane wrapper; PR CI owns full suites/platform and
WASM checks. The controller's real run must feed actual `rf surface get` reads
from rf-produced own-agent cards through a `card-pack`-signed package and this
real-process driver, inspect mutations and refusals (bad id, bounds, tamper),
and retain the authenticated read evidence. Fixture/engine proof is not that
real account flow. SDK trust regeneration/session wiring, mobile linking,
authenticated actions and bounded native image decoding remain M3/B/host work.
