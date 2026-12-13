# Federation HTTP listeners

There is no combined listener. `RAMFLUX_FEDERATION_PUBLIC_ADDR` defaults to
`127.0.0.1:18082`; `RAMFLUX_FEDERATION_ADMIN_ADDR` defaults to `127.0.0.1:18089`.
Both listeners start independently. Binding them to the same address fails startup.
The public handler has no admin token or federation trust-store reference.

Production Compose binds both inside the container, publishes only public port
18082 (`RAMFLUX_FEDERATION_PUBLIC_PORT`), and sends the router's
`RAMFLUX_ROUTER_FEDERATION_FORWARD_URL` to
`http://ramflux-federation:18084/internal/home-node-migration/forward`.
Admin port 18084 has no host mapping. Only trusted services should join this
Compose network; container-network access is not a substitute for the admin token.
A host installation keeps admin on loopback unless explicitly configured otherwise.
Expose the public listener through the deployment's HTTPS termination when needed;
never route public ingress to the admin listener. Public requests to admin paths
return 404 even with a valid token. Admin does not alias public client routes.

`demo-node.sh` retains `DEMO_HTTP_PORT` (default 59482) as its client HTTP origin;
it writes `RAMFLUX_FEDERATION_PUBLIC_PORT`; administration is unpublished unless
the operator explicitly selects the loopback-only overlay below.
The old `RAMFLUX_FEDERATION_ADMIN_PORT` host mapping is removed. Operators and
fixtures must configure separate public and admin addresses, rather than expect
an old combined endpoint to work.

## Production route inventory and readers

| Listener | Method and path | Reader / caller |
| --- | --- | --- |
| Public | GET `/healthz` | Operator/demo HTTP readiness |
| Public | GET `/.well-known/ramflux/client` | SDK node discovery, demo status and node fingerprint verification |
| Public | GET `/.well-known/ramflux/server` | Peer signed node discovery, `rf admin federation peer` well-known URLs |
| Public | GET `/mvp1/prekey/{selector}` | SDK/CLI prekey consumers using `RAMFLUX_CLIENT_PREKEY_HTTP_URL` or recipient prekey URL; proxies authenticated router mesh |
| Public | GET `/v1/key-packages/{anchor}` | A peer's client fetching one MLS key package per device of the anchor from its pinned home (`key_package_http_url`); per source address limit in memory only; proxies router mesh |
| Public | GET `/mvp1/device-manifest/{selector}` | SDK device authority consumers on the same client HTTP origin; proxies router mesh |
| Admin | GET `/healthz` | Private operator / production peering fixture readiness |
| Admin | POST `/admin/federation/peer` | `rf admin federation peer`, private operator tooling; token required |
| Admin | POST `/admin/federation/discover` | Private discovery/pinning tooling; token required |
| Admin | POST `/internal/home-node-migration/forward` | Router local home-node migration forwarding; token required |
| Admin | POST `/s8/federation/mesh-observability` | Private operator / production peering fixture transport diagnostics; token required |
| Admin | POST `/admin/federation/node-block` | Operator node block (local bad-node advisory); token required |
| Admin | POST `/admin/federation/ingress-limits` | Operator ingress limits for peer-node traffic (read, or replace the stored record); token required |
| Admin | POST `/internal/username-directory` | Local username-directory RPC from the node's own services (Unix builds only); no admin token, the payload carries its own authority |
| Admin | POST `/internal/home-migration/peer` | Local home-migration peer RPC from the node's own services; no admin token, payload-authenticated |
| Admin | POST `/internal/attachment-renewal/peer` | Local attachment-renewal peer RPC from the node's own services; no admin token, payload-authenticated |

Reserved for the operator console (not implemented in beta): identity `ramflux-admin`,
path prefix `/admin/v1/`, loopback port 18090 (`RAMFLUX_ADMIN_LOOPBACK_PORT`). See
[deploy/README.md](../deploy/README.md#reserved-names-for-the-operator-console).
`POST /mvp6/registration/policy` is a mesh route admitted only for identity `ramflux-admin`
(router per-route caller policy); no service holds that identity in beta.

All other HTTP routes/methods return 404. Existing mesh mTLS/QUIC routes, including
peer envelope delivery and retention GC, retain their separate authenticated mesh
listener and are not exposed by either HTTP handler. Prekey selection and response
payloads are unchanged; the public proxy allows only the two GET read prefixes above. POST
`/mvp1/prekey/fetch` is unsupported and returns 404; no router handler or client
consumer exists for that route.

## Authenticated mesh route inventory

TCP TLS and QUIC expose the following shared routes, on the independently configured
mesh listener (Compose port 7443). Neither HTTP listener forwards these paths.

| Method and path | Reader / caller |
| --- | --- |
| GET `/healthz` | Authenticated mesh health probes |
| GET `/mvp9/federation/trust-snapshot` | Relay trust consumers over authenticated mesh |
| POST `/s8/federation/envelope` | Node-signed envelopes; the client certificate supplies no authority |
| POST `/internal/retention/gc_sweep` | Local retention service only; node and service identity enforced |

The federation listener permits absent client certificates. Every route except
`POST /s8/federation/envelope` requires a verified mesh identity, checked before body
reads on TCP, Quinn and compio; unknown routes deny access. Health and trust snapshot
require a known non-retention service on this node. Retention can call only `gc_sweep`
among protected routes and must belong to this node. Migration and attachment renewal
require a remote federation identity: migration binds its node to the signed call's
claimed peer, and renewal binds it to the requested home node. Envelope handling
uses only the signed request, regardless of whether a verified certificate is present.

Envelope senders use server-authenticated TLS with pinned server roots, without a client
certificate, in pools separate from service mTLS. First contact stages canonical HTTPS
signed discovery and verifies the node request before atomically publishing trust. Existing
pins never trigger inbound discovery or capability refresh. Requests must target this node,
fit the 2 MiB body cap, have TTL at most 604800 seconds, be unexpired and be no more than
60 seconds in the future. Malformed signature encodings reject before discovery; a
well-formed signature for an unknown source requires its discovered key to verify.

Inbound discovery has 64 attempts/hour, four per remote IP/hour, four concurrent workers,
a 128-node coalescing cache and a 60-second negative cache. Only invalid records from
completed canonical discovery fetches enter the negative cache; DNS, transport, deadline
and capacity refusals do not. Discovery owns a fresh ten-second deadline independent of
the triggering request. A late caller cannot publish a pin, but successful discovery stays
cached for a genuine caller. Failures never create node blocks. The 16 new pins/hour
sub-quota is recorded by `InboundSigned` pin provenance and survives restart within the
shared 32/hour and 1024 total pin limits. Outbound discovery retains its separate
32-attempt/hour allowance. Sixteen source IPs can exhaust the 64/hour inbound budget;
callers sharing an IP share its allowance.

New-source connections and handshakes each have 16 process-wide slots, two per IP and
two per IPv4 /24 or IPv6 /64. Repeat network groups cannot consume the final four slots.
New-source requests have eight slots, two per IP/group, with two slots reserved for new
groups. Previously verified source addresses use separate 16-slot connection/handshake
and 32-slot request pools (four per group, two per IP, four-slot new-group headroom).
The address cache is process-local, expires after one hour and holds at most 128 entries;
only verified TLS identities or authenticated signed requests populate it. Address hints
provide scheduling capacity, never certificate or envelope authority. Verified mTLS
connections bypass anonymous connection/request pools. Enough distinct groups can still
exhaust a finite pool, and co-located callers share fairness limits.

Anonymous connections serve at most four requests. TCP anonymous headers and QUIC
pre-stream idle waits expire after two seconds; request bodies/processing retain a
10-second absolute deadline. Handshakes expire after five seconds. Quinn and compio
accept new arrivals independently of outstanding handshakes; all transports share source
accounting. QUIC synchronous workers retain their permits through cancellation.

QUIC frames place `method` and `path` before `body`, as the mesh request serializer does.
A bounded routing header is admitted before any body value is read; body-first or
unroutable frames refuse. Strict I-JSON validation still covers the complete admitted frame.

Both transports use the same durable federation inbound receipt table in redb. Committed
receipts are checked only after node and device authentication, survive service restart,
and are retained until envelope expiry. A captured valid request returns the duplicate
outcome without another delivery; expired requests refuse. A crash before receipt commit
retains the existing at-least-once behavior and router deduplication boundary.

TCP mTLS also serves `POST /internal/cross-node/forward` only to the exact
`spiffe://<local-node>/ramflux-router` identity. The router takes the federation
endpoint from `mesh.endpoints.federation`, authenticates its service certificate
with the configured mesh CA, and submits `{target_node, envelope}` within a
10-second absolute deadline, bounded headers and a 1 MiB reply cap before allocation.
The TCP reader checks the exact same-node router identity after bounded headers and
before reading or allocating the body; a refusal closes the connection with 403.
This route's compact request cap is 1,048,669 bytes: the 1 MiB complete envelope cap,
a 63-byte ASCII target node id and 30 bytes of JSON framing. The router applies the
same request cap before writing and refuses explicit endpoint schemes other than
`https://`; bare mesh socket addresses still use TLS. Cross-node QUIC submit jobs
hold a separate eight-job permit inside the existing 64-job blocking dispatcher,
including across caller cancellation, leaving 56 slots for other routes.
The handoff writes at most once; transport retries remain caller-owned.
Federation supplies the local source node, attaches
source authority and signs through the ordinary outbound flow. This same-node
handoff has no admin-token input and is independent of migration forwarding.

## Integration fixture control plane

The `itest-http` feature plus `RAMFLUX_ITEST_HTTP=1` enables an additional
**test-only** control listener. Its default is loopback port 18086; itest Compose
binds container port 18086 and publishes it using the existing
`RAMFLUX_ITEST_FEDERATION_HTTP_PORT`. It is not the production public or admin
handler. Production builds do not enable this feature. Legacy fixture
`federation_url` variables refer to this control plane, not a client origin.

| Test-control method and path | Reader / caller |
| --- | --- |
| GET `/healthz` | Fixture readiness |
| GET `/s8/federation/mesh-observability` | S8 transport assertions |
| GET `/.well-known/ramflux/server` | S8 test discovery fixture |
| POST `/s12/federation/discovery/resolve` | S12 pin/discovery fixture |
| GET `/s12/federation/discovery/pin/{node}` | S12 pin assertions |
| POST `/mvp4/federation/route` | Route setup fixtures |
| POST `/mvp4/federation/trust-status` | Trust-state fixtures |
| GET `/mvp4/federation/can-deliver/{node}` | Trust assertions |
| POST `/mvp8/federation/handshake` | Admission fixtures |
| GET `/mvp8/federation/capabilities/{node}` | Capability assertions |
| POST `/mvp8/federation/friend-request` | Cross-node friend-request fixtures |
| POST `/mvp7/federation/tombstone` | Federation deletion fixtures |
| GET `/mvp7/federation/tombstone/{node}` | Tombstone assertions |

Production peering fixtures use `docker-compose.itest.admin.yml` only when they
explicitly supply `RAMFLUX_ITEST_FEDERATION_ADMIN_PORT`. This publishes admin on
host loopback for the test CLI; their public discovery/prekey port is independent.
The override is never included by demo-node.sh or normal production Compose.

## Public bounds, errors and host configuration

`RAMFLUX_FEDERATION_PUBLIC_MAX_CONNECTIONS` and
`RAMFLUX_FEDERATION_ADMIN_MAX_CONNECTIONS` each default to 64 concurrent connections;
valid values are 1..4096 and invalid configuration fails startup. Excess connections
close immediately without spawning another worker on either listener. Slots are released after
success, request failure or normal worker return. Production uses `panic = "abort"`,
so a worker panic terminates the process rather than unwinding and releasing only
that slot. The existing request read timeout still applies. Public 500 responses
contain only `internal server error`; causes are logged privately.

With `RAMFLUX_FEDERATION_PER_SOURCE_LIMITS=on` (the default), the public listener
also limits each source independently. Concurrent connections default to 8 per
source and 16 per IPv4 `/24` or IPv6 `/48`. A connection-open token bucket and a
request token bucket both default to 20 per second with a burst of 40. Connection
rate and source-slot refusals receive a generic 503 from a tracked worker when a
global slot is available; global-cap refusals close immediately. Request-rate
refusals receive a generic 429.

Source accounting is derived only from the accepted socket address.
`X-Forwarded-For`, `Forwarded`, and similar HTTP headers are not trusted. A reverse
proxy therefore appears as one source unless it preserves addresses at a trusted
transport boundary. Set `RAMFLUX_FEDERATION_PER_SOURCE_LIMITS=off` when a trusted
proxy or port forward cannot preserve them; the global connection and HTTP framing
limits remain enforced. The service emits a one-time warning when more than 90%
of a 100-connection observation window comes from one private or loopback address.

IPv4 addresses have independent buckets and an additional `/24` connection cap.
IPv6 addresses aggregate per `/64`, with an additional `/48` connection cap, so
privacy addresses from one routed prefix cannot consume the global slots. The
source table defaults to 4096 entries and inactive entries expire after 300
seconds. At capacity, an O(1) LRU index evicts an idle entry, preferring a fully
refilled bucket; active entries are never evicted. Capacity must be greater than
the global connection cap or startup fails. Configure the service with:

| Runtime setting | Default | Valid range |
| --- | ---: | ---: |
| `RAMFLUX_FEDERATION_PER_SOURCE_LIMITS` | `on` | `on`, `off` |
| `RAMFLUX_FEDERATION_PUBLIC_MAX_CONNECTIONS_PER_SOURCE` | 8 | 1..4096 |
| `RAMFLUX_FEDERATION_PUBLIC_MAX_CONNECTIONS_PER_PREFIX` | 16 | 1..4096 |
| `RAMFLUX_FEDERATION_PUBLIC_CONNECTION_RATE_PER_SECOND` | 20 | 1..1000000 |
| `RAMFLUX_FEDERATION_PUBLIC_CONNECTION_BURST` | 40 | 1..1000000 |
| `RAMFLUX_FEDERATION_PUBLIC_REQUEST_RATE_PER_SECOND` | 20 | 1..1000000 |
| `RAMFLUX_FEDERATION_PUBLIC_REQUEST_BURST` | 40 | 1..1000000 |
| `RAMFLUX_FEDERATION_PUBLIC_SOURCE_TABLE_CAPACITY` | 4096 | 1..65536 |
| `RAMFLUX_FEDERATION_PUBLIC_SOURCE_IDLE_SECONDS` | 300 | 1..86400 |

Compose uses the corresponding `RF_COMPOSE_` aliases. Invalid values fail service
startup. The global connection cap remains an independent upper bound.

Published ports into the demo's bridge network preserve client source addresses
only with a rootful Linux Podman or Docker engine. Rootless bridge publishing uses
a port proxy even when Podman's default rootless network command is `pasta`, and a
Podman machine uses a host proxy; both collapse clients onto a private source. The
demo wrapper therefore defaults the switch to `off` for rootless, machine/remote,
and unknown topologies, with a warning, and to `on` only for detected rootful Linux.
An explicit operator `on` or `off` is never overwritten; `on` in a collapsing or
unknown topology emits a warning. Operators must verify the address observed by the
federation container before forcing `on`. A source-preserving rootless topology is
tracked separately and is not provided by the bridge-network demo.

For host runs, set `RAMFLUX_FEDERATION_PUBLIC_ADDR` and
`RAMFLUX_FEDERATION_ADMIN_ADDR` to distinct available addresses, for example
`127.0.0.1:19082` and `127.0.0.1:19087`. The native admin default 18089 avoids
the itest relay (18084) and retention (18087) default host ports. Occupied public/admin binds fail startup
with the listener name and attempted address; they never silently share a socket.
Compose explicitly retains internal admin 18084 and router forwarding on that port.

## Operator administration over SSH

Production opt-in (supply the normal production secret/config inputs as usual):

```sh
export RAMFLUX_FEDERATION_ADMIN_LOOPBACK_PORT=59487
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.admin.yml up -d
ssh -L 59487:127.0.0.1:59487 operator@node.example
```

Use the existing private admin token with `rf admin federation` and an admin URL
of `http://127.0.0.1:59487` through the tunnel. In a demo operator env file, set
`DEMO_ADMIN_LOOPBACK_PORT=59487`, then run `demo-node.sh up ENV_FILE`. Retain that
selection for maintenance commands. The script writes a concrete port input and
includes the saved `compose.admin.yml`. An empty/unset selection on the next `up`
removes the host mapping. Only a numeric port is accepted, never a bind address;
the overlay hard-codes `127.0.0.1` independently of `DEMO_BIND_ADDR`. No public
firewall opening is needed. Production operators likewise omit the overlay from
the next `up` to remove access.

The router-to-federation admin hop carries its token in the JSON body over plain
HTTP on the trusted Compose network. It is not mTLS-protected. Restrict network
membership; mTLS for this hop is a separate hardening card.

## Peer-node ingress limits

Messages that peer nodes deliver to local recipients are counted on the receiving
federation service, per clock hour (per clock minute for the attempt rate), in memory
of that process. The limits are one operator record in the federation store. It is
read at start and applied at once when changed; no restart is needed.

| Field | Counts | Initial value (no record) |
| --- | --- | --- |
| `peer_recipient_per_hour` | messages from one peer node to one local recipient | unlimited |
| `peer_recipient_bytes_per_hour` | envelope bytes from one peer node to one local recipient | unlimited |
| `recipient_per_hour` | messages from all peer nodes to one local recipient | 500 |
| `recipient_bytes_per_hour` | envelope bytes from all peer nodes to one local recipient | 8388608 (8 MiB) |
| `peer_per_minute` | delivery attempts from one peer node | 600 |
| `peer_bytes_per_hour` | envelope bytes from one peer node | 67108864 (64 MiB) |

Read the limits in force (through the admin tunnel described below):

```sh
curl -s http://127.0.0.1:59487/admin/federation/ingress-limits \
  -H 'content-type: application/json' -d '{"admin_token":"<token>"}'
# {"stored":false,"limits":{"peer_recipient_per_hour":null,...,"peer_per_minute":600,...}}
```

Replace the record by sending `limits`. The record is replaced whole: every field that
is absent or `null` becomes unlimited, so send every limit you want to keep. Zero is
refused with 400 (refusing a node is `node-block`'s job); negative numbers, unknown
field names and non-integers are refused with 400.

```sh
curl -s http://127.0.0.1:59487/admin/federation/ingress-limits \
  -H 'content-type: application/json' -d '{"admin_token":"<token>","limits":{
    "peer_recipient_per_hour":60,"recipient_per_hour":500,
    "recipient_bytes_per_hour":8388608,"peer_per_minute":600,
    "peer_bytes_per_hour":67108864}}'
```

A delivery over a set limit is refused with the permanent outcome `rejected_limit`,
which the sender's node does not retry. An unlimited field skips its check and keeps no
counter, so a limit switched on during an hour counts from that moment. Counters start
empty when the federation service restarts; the record itself persists.

## Request resource limits

Both HTTP listeners cap headers and bodies before allocation. Bodies are read in
fixed-size chunks rather than reserving the declared Content-Length. Invalid or
duplicate lengths and unsupported Transfer-Encoding return 400; oversized headers
or bodies return 413; timeouts return 408. The public response bodies are generic.
An absent body length means zero bytes; huge declarations never drive an allocation.

Public defaults: 8 KiB headers, 64 KiB body, 10 seconds from accept for headers and
body together. Admin defaults: 64 KiB headers, 1 MiB body, 30 seconds. Each socket
read is also bounded to five seconds or the remaining whole-request budget,
whichever is smaller. Slow trickle traffic cannot renew that budget. Configure
`RAMFLUX_FEDERATION_{PUBLIC,ADMIN}_{MAX_HEADER_BYTES,MAX_BODY_BYTES,REQUEST_TIMEOUT_SECONDS}`.
Allowed maxima are 64 KiB headers, 64 MiB body and 3600 seconds; all values must be
positive integers. Compose uses the corresponding `RF_COMPOSE_` input aliases;
demo writes concrete inputs from its operator env file. The shared reader's default
body cap is 1 MiB. Parsing rejection is fail-closed and never shares admin routes.

Global-cap refusal closes the excess socket immediately; the peer may observe EOF
or a reset. No response write or drain runs on the accept thread.

## Response delivery and bounded shutdown

Federation responses are serialized before socket writes. Every write uses the
remaining request budget, with at most five seconds for response delivery; partial
progress never renews either deadline, including on kernels whose socket timeout can
restart within one large write call, because each syscall is capped at 64 KiB.
Mesh/router work retains its own transport timeouts, but cannot restart the response
budget. A read which exhausts its budget may send only the 408 rejection using a
separate 100 ms allowance. If admin handler work completes after the response budget,
the server sends a bounded 504 stating that the operation outcome is unknown; callers
must reconcile state before retrying a non-idempotent request. Failed partial writes
are logged and closed; no second response is appended to a partial response.

After a complete response the server shuts down its write half, then drains unread
request bytes with a fixed buffer until EOF or 100 ms, capped by the remaining
request budget. Small oversized headers which finish arriving within that drain
window receive a complete 413 rather than a truncated status line. A larger or slow
finite header, or a peer which streams indefinitely beyond the drain budget, may
still see a reset after the response; it cannot prolong a worker slot.
Source-limit 503 remains best-effort: unread queued bytes may cause a reset.
Its tracked worker has a one-second write deadline and participates in shutdown.
On SIGTERM or SIGINT, accept loops stop, idle sockets are interrupted, admitted
requests retain their response-write guards through the configured grace, and the
coordinator force-closes remaining sockets before dropping the final store owners.

The demo validates all six header/body/deadline inputs and both connection caps
before creating state, invoking tools or recreating containers. Explicit empty,
unresolved, malformed, zero and out-of-range values fail; unset values use the
listener defaults. Production and itest Compose accept the corresponding
`RF_COMPOSE_FEDERATION_ADMIN_MAX_CONNECTIONS` input, as for the public cap.

The admin hop still uses a bearer token over plaintext HTTP inside the Compose
network. Thread caps and timeouts do not provide transport confidentiality or peer
authentication. Keep network membership restricted; authenticated TLS for this hop
remains separate follow-up work and is not implemented by these limits.

Router mesh administration is a separate opt-in. `docker-compose.admin.yml`
only publishes federation administration. Direct Compose operators explicitly
add `docker-compose.router-admin.yml` and supply
`RAMFLUX_ROUTER_ADMIN_PORT`. The demo wrapper instead uses
`RAMFLUX_ROUTER_ADMIN_ENABLED=1` (default 0) and
`RAMFLUX_ROUTER_ADMIN_PORT` (default 59488 when enabled). The port is
validated only when enabled, is absent from disabled runtime.env files, and must
be 1024–65535 and distinct from the other configured ports. `up` refuses a busy
port unless it belongs to the existing running, owned router mapping. Saved
snapshots include the independent selection and overlay for rollback/recovery.
The listener remains loopback-only and requires mesh mTLS plus its admin token.
