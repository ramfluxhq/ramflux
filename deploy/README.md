# Persistent LAN demo node

`./deploy/scripts/demo-node.sh {up|down|status|logs} ENV_FILE` runs the production
seven-service compose as an isolated, persistent demo project. Use a Linux host
with Docker Compose v2 or Podman with podman-compose 1.3.0 (or a compatible
compose provider), the pinned Rust toolchain, native build dependencies, OpenSSL,
Python 3, and sufficient disk space. No test service images
or relay HMAC key are used. The operator env file is required and is trusted shell
configuration: keep it outside the repository and restrict it to its owner.

## Compose interpolation inputs

The checked-in Compose files support Docker Compose v2 and podman-compose 1.3.0.
Service environment names remain `RAMFLUX_*`. Inputs that previously used their own
service name as an interpolation default now use a separate `RF_COMPOSE_*` name;
[compose-inputs.json](compose-inputs.json) lists every old service key and its new
Compose input. For example:

```dotenv
RF_COMPOSE_FEDERATION_NODE_ID=demo.example.org
RF_COMPOSE_CLIENT_GATEWAY_QUIC_ADDR=demo.example.org:443
RF_COMPOSE_NOTIFY_PROVIDER_CREDENTIALS_FILE=/run/secrets/providers.json
```

Migrate the mapped names in operator Compose env files or exported Compose inputs.
Names absent from the map, including published-port variables and the required
federation offline-root pin, retain their existing spelling. **Breaking operator
migration:** production security/identity inputs must now be explicitly configured;
unset or empty required inputs fail closed. Only optional inputs retain `:-`
defaults. Explicit migrated values and shared references retain their values.
Run the [mandatory preflight](#mandatory-compose-input-preflight-breaking-operator-migration)
with the same env files before every Compose command.
Production voice still requires a public endpoint, now supplied by
`RF_COMPOSE_RELAY_VOICE_PUBLIC_ENDPOINT`. Direct service launches continue to use
the original `RAMFLUX_*` runtime environment names.

The demo wrapper keeps `identity.env` unchanged and appends matching Compose aliases
to its private generated `runtime.env`. Existing demo data needs no identity,
certificate or volume migration: the next `up` regenerates that file. The integration
harness passes the mapped input aliases, preserving fixture-over-process
precedence and bootstrap inputs, generates admin tokens, runs preflight, and lints
against reintroduced self-defaults and missing aliases.

Services ignore literal `${…}` values only for the explicit non-security tuning
allowlist, with a key-only warning. Other unresolved inputs, including optional
security file paths, fail startup. Malformed relay budgets remain fatal. Other
optional numeric/runtime inputs retain their defaults; explicit empty settings
keep their existing meaning. Concrete secrets and trust files still undergo
normal validation; unresolved paths cannot select replacement signing material.

The following tests render all Compose variants without contacting a container
engine. `DEMO_TEST_PODMAN_COMPOSE` selects the installed provider; optionally set
`COMPOSE_TEST_DOCKER_COMPOSE` to a Docker Compose v2 command or standalone binary.
The Podman stub refuses every operation except `--version`.

```sh
DEMO_TEST_PODMAN_COMPOSE=podman-compose \
COMPOSE_TEST_DOCKER_COMPOSE='docker compose' \
  python3 -m unittest discover -s deploy/scripts/tests -v
```

Published discovery is verified with `curl`, Python 3, and OpenSSL 3. LibreSSL
lacks the required Ed25519 CLI support. No separate helper binary is required.

Create an operator-only env file (replace the paths and advertised DNS name):

```sh
DEMO_HOST=demo.example.org
DEMO_PROJECT=ramflux-demo
DEMO_DATA_DIR=/srv/ramflux-demo
# Optional defaults:
# Gateway client capabilities written into router.toml and federation.toml.
# Unknown names are refused. The default is the pair the gateway build serves:
# DEMO_GATEWAY_CLIENT_CAPABILITIES=gateway.session_push.v1,gateway.ephemeral.v1
# Public HTTPS reverse-proxy origin, with no path or trailing slash:
# DEMO_PUBLIC_ORIGIN=https://demo.example.org
DEMO_NODE_ID=demo.invalid
DEMO_GATEWAY_PORT=59443
DEMO_RELAY_PORT=59447
DEMO_HTTP_PORT=59482
DEMO_TURN_PORT=59478
DEMO_MESH_PORT=59453
DEMO_BIND_ADDR=0.0.0.0
# Image tag defaults to DEMO_PROJECT, isolating demo image tags across projects.
DEMO_VERSION=ramflux-demo
# Opt in only after loading all seven matching images into this host's engine.
# DEMO_PREBUILT_IMAGES=1
# Health wait controls can change without changing the project identity/settings:
DEMO_HEALTH_TIMEOUT_SECONDS=180
DEMO_HEALTH_POLL_SECONDS=2
# Router daily new-principal quota for each IPv4 /24 or IPv6 /64 (1..4096):
# RAMFLUX_CUSTODY_NEW_PRINCIPALS_PER_PREFIX_PER_DAY=8
# RAMFLUX_CUSTODY_NEW_PRINCIPALS_PER_DAY=256
# Public gateway limits written into gateway.toml; unset keeps the gateway defaults.
# Each cap pair is set together, with the per-source cap not above the total:
# DEMO_GATEWAY_TCP_TLS_MAX_CONNECTIONS=256
# DEMO_GATEWAY_TCP_TLS_MAX_CONNECTIONS_PER_SOURCE=16
# DEMO_GATEWAY_QUIC_MAX_CONNECTIONS=256
# DEMO_GATEWAY_QUIC_MAX_CONNECTIONS_PER_SOURCE=16
# DEMO_GATEWAY_INBOUND_FRAME_BUDGET_BYTES=100663296
# DEMO_GATEWAY_INBOUND_FRAME_BUDGET_PER_SOURCE_BYTES=5242880
# QUIC flow-control windows of the gateway and relay client endpoints (bytes):
# RAMFLUX_GATEWAY_QUIC_RECEIVE_WINDOW=262144
# RAMFLUX_GATEWAY_QUIC_STREAM_RECEIVE_WINDOW=262144
```

Node secrets are mode 0640 and the capability-dropped services read them through
the operator's group (`RAMFLUX_SECRET_GID`, set to `id -g` by the wrapper). See
`docs/server-data.md` for rootful Docker and rootless Podman.

`DEMO_HOST` accepts a DNS name or IPv4 address, without a URL scheme or port.
`DEMO_NODE_ID` is the stable logical identity, independent of the host name.
Optional `DEMO_PUBLIC_ORIGIN=https://demo.example.org` selects the advertised
prekey URL and the discovery verification origin. It must be an HTTPS origin
with a DNS name or IPv4 address and optional port, without credentials, a path
(including a trailing slash), query, or fragment. Invalid input is refused as
`DEMO_PUBLIC_ORIGIN_INVALID` before deployment. Without it, the origin is
`http://DEMO_HOST:DEMO_HTTP_PORT`. Configure HTTPS termination separately and
forward discovery and prekey routes to the public HTTP listener.
Gateway and relay continue to advertise `DEMO_HOST:<port>` with their existing
server names and pinned TLS. Both `DEMO_HOST` and `DEMO_PUBLIC_ORIGIN` are frozen
in the owner settings; changing either requires a fresh data directory and
project. Existing state is never migrated to a new host or origin.
The data directory must initially be empty and dedicated to this project. Once
initialized, settings and its canonical path are frozen: restore the original env
file if they change. Use another project and directory for a separate deployment.
Use distinct ports for separate projects. `DEMO_MESH_PORT` binds only to loopback;
other published ports bind to `DEMO_BIND_ADDR`. Allow the configured gateway
TCP/UDP, relay UDP, discovery/prekey HTTP TCP, and TURN TCP/UDP ports through the
host firewall as appropriate for the demo LAN. DNS must resolve from the desktop.
IPv6 advertisement is not supported by this wrapper. The default 594xx ports
leave the integration fixtures' 584xx ports available. Existing project settings
remain frozen: if a project was initialized with other ports, specify those ports
explicitly in its env file rather than editing its ownership marker or purging data.

```sh
cd /path/to/ramflux
chmod 600 /path/to/demo.env
# Build dependencies must be installed; use the workspace's default target directory.
unset CARGO_TARGET_DIR
sh deploy/scripts/demo-node.sh up /path/to/demo.env
sh deploy/scripts/demo-node.sh status /path/to/demo.env
sh deploy/scripts/demo-node.sh logs /path/to/demo.env
sh deploy/scripts/demo-node.sh down /path/to/demo.env
# Explicitly destroy only this project's named volumes and private trust directory:
sh deploy/scripts/demo-node.sh down /path/to/demo.env --purge
```

### Prebuilt images for hosts that cannot compile

The default `up` path remains a local Rust build followed by Compose `--build`.
For a small target host, build and export the seven images on a separate Linux
host with the same CPU architecture. Choose one immutable `DEMO_VERSION` tag and
use it for every image:

```sh
cd /path/to/ramflux
DEMO_VERSION=release-2026-10-27
sh deploy/scripts/build-prod-images.sh
product_version=$(python3 deploy/scripts/demo-node-config.py "$PWD" "$PWD" product-version)
product_revision=$(python3 deploy/scripts/demo-node-config.py "$PWD" "$PWD" product-revision)
for service in gateway router notify federation relay signaling retention; do
  docker build -f deploy/Dockerfile \
    --build-arg "BIN=ramflux-$service" \
    --build-arg "RAMFLUX_PRODUCT_VERSION=$product_version" \
    --build-arg "RAMFLUX_PRODUCT_REVISION=$product_revision" \
    -t "ghcr.io/ramfluxhq/ramflux-$service:$DEMO_VERSION" .
done

```

Use `podman build` with the same `--build-arg` values when Podman is the selected
engine. Those arguments become the image labels
`org.opencontainers.image.version` and `org.opencontainers.image.revision`.
Follow the
one-image-per-archive transfer procedure and image identity checklist in
[Upgrading or rolling back](#upgrading-or-rolling-back-an-existing-demo-and-private-admin-access).
Load all seven archives into the same engine/user context used by the wrapper,
then set `DEMO_VERSION=release-2026-10-27` and `DEMO_PREBUILT_IMAGES=1` in the
operator env file.

With this explicit opt-in, `up` still runs configuration preflight but skips the
local Cargo build and invokes Compose with `--no-build`. Before Compose starts,
the wrapper inspects all seven exact `ghcr.io/ramfluxhq/ramflux-<service>:TAG`
images in the detected engine. It lists every missing image and exits without
starting the project if any image is absent. It never pulls or substitutes tags.
It then reads the two product labels with `podman image inspect` or
`docker image inspect`, snapshots them, and compares discovery with those
facts. A missing or malformed label is a typed error. The deploying checkout's
version and commit are not used in their place.

Initialization, local `status`, and remote verification use the product scripts
in this repository (`demo-node-trust.py` and `verify-remote-discovery.py`) plus
`curl` and OpenSSL 3. Nothing is copied from another repository.

Federation header, body, timeout and connection limits are validated before every
local command. An invalid value therefore also blocks `status`, `logs`, `down` and
`down --purge`; correct the operator env before retrying the maintenance command.

### Optional username directory

The self-hosted form remains `DEMO_USERNAME_DIRECTORY=1`: it runs a centre and
protected witness alongside the node's home. The witness registers this node
only and refreshes that list hourly. It publishes centre TCP/UDP 59484 and home
TCP 59485 by default (`DEMO_USERNAME_CENTER_PORT`, `DEMO_USERNAME_HOME_PORT`).

To join a separately operated centre instead, put these values from its trusted
operator in the node's private env file (the example values are placeholders):

```sh
DEMO_USERNAME_EXTERNAL_CENTER=1
DEMO_USERNAME_CENTER_URL=https://directory.example.org:59484
DEMO_USERNAME_CENTER_ID=directory.example.org
DEMO_USERNAME_CENTER_PUBLIC_KEY=<canonical-unpadded-base64url-32-byte-public-key>
DEMO_USERNAME_CENTER_TLS_SERVER_NAME=directory.example.org
DEMO_USERNAME_TRUST_GENERATION=1
DEMO_USERNAME_CENTER_CA_FILE=/etc/ramflux/directory-ca.pem
# Optional, default 59485:
DEMO_USERNAME_HOME_PORT=59485
```

Replace the public-key placeholder before sourcing this file. Both forms require
a canonical lowercase DNS `DEMO_NODE_ID` and the existing custody provisioning
inputs. Selecting both forms refuses startup. External inputs are mandatory:
the HTTPS origin needs an explicit canonical port, the id and TLS name must be
canonical DNS, the key must decode to 32 bytes, and generation must be a positive
safe integer. The CA must be readable nonempty PEM, at most 16384 bytes. Startup
copies it into state as `username-center-ca.pem`; snapshots include that file.
Only router/federation receive home settings; no centre, witness or init
container is created. The home volume is provisioned once; a missing database
in an already provisioned volume refuses startup rather than reconstructing it.

Give the centre operator the node's public signing key from `identity.env` over
a trusted channel. On the centre, use the registration procedure in
[the central deployment guide](central/README.md): the witness's
`RAMFLUX_USERNAME_REGISTERED_NODES_FILE` contains
`{"v":1,"generated_at":<current-Unix-seconds>,"nodes":[{"node_key":"<node-public-key>","state":"active"}]}`.
Preserve other entries and publish with tmp+rename. Refresh before 86400 seconds;
the witness reloads every five seconds. Entries contain only `node_key` and
`state` (`active` or `suspended`), with no node id, origin or generation fields.

Home reports go outbound over mTLS TCP to the centre's supplied port. There is
no centre/witness callback. A resolving home fetches the target home's profile:
allow inbound TCP `DEMO_USERNAME_HOME_PORT` from resolving nodes and permit DNS.
The node automatically signs and reports its home URL
`https://DEMO_HOST:DEMO_USERNAME_HOME_PORT`, TLS name `ramflux-federation`, public
node identity and its own mesh CA (`certs/federation/ca.pem`). These do not need
manual installation at the centre. For private-address home destinations, the
resolving home's `RAMFLUX_USERNAME_PRIVATE_PEERS_FILE` must explicitly allow the
exact `{node,public_key,origin}` triple; it does not configure centre trust and
is forbidden on centre/witness roles. The demo tool pins its own home only.

Use `up`, `status`, `upgrade`, `rollback`, `recover` and `down` with the same env
file. `up` can enable either form on a running stock node without changing its
ordinary settings. An existing self-hosted selection cannot switch to external
in place: it is refused before changing state or stopping containers. Other
username settings are frozen too. Upgrades change only `DEMO_VERSION`; rollback
and recovery require the target snapshot's username selection and restore its
CA bytes. If enabling external failed and the last good snapshot was stock,
remove the new username lines before `recover`; then re-enable with `up`.
Keep the operator CA source available for subsequent `up`/`upgrade`; maintenance
uses the saved copy and does not require the source file. TURN is independent.

### Optional central edge

This option requires Python 3.11 or newer. After the centre operator approves
this node's signing key and generation, obtain
their public `rfc-centre-pin-1` bundle over a trusted channel. Add to the private
operator env file:

```sh
DEMO_CENTRE_EDGE=1
DEMO_CENTRE_PIN_BUNDLE=/etc/ramflux/centre-pin.json
# Optional; use the generation approved by the centre:
DEMO_CENTRE_KEY_GEN=1
# Optional declared region, never inferred from the address:
# DEMO_CENTRE_REGION=US
# DEMO_CENTRE_SUBDIVISION=US-CA
```

The bundle must contain `kind`, `centre_id`, `edge` (`host`, integer `port`,
`transport="quic"`, `alpn`, `ca_pem`), `push_keyset_verify` and `directory_verify`.
Each verify list has one or two distinct key ids and canonical, unpadded base64url
32-byte public keys. The three ALPNs are exactly `rfc-node-1`, `rfc-push-1`,
`rfc-dir-1`. Each CA is exactly one parseable PEM certificate. Unknown fields,
duplicate JSON fields, malformed values and files over 64 KiB refuse startup
before any container starts. An optional `username` pin object is preserved;
this option does not select or change either username form.

Federation alone reads `[node_report]` and `[node_directory]`; federation,
gateway, notify and router read `[push_central]`. The tool writes public
`centre-pin.json`, `centre-edge.json` and `centre-edge-ca.pem` into the private
state directory and every version snapshot. `centre-edge.json` records the
resolved IP socket address, approved generation, declared region and bundle
digest. The host is resolved once per `up`/`upgrade`, within ten seconds, choosing
the numerically first IPv4 address, otherwise IPv6. Rollback/recovery retain the
saved address and pins without DNS or the source bundle. If DNS changes, run
`up` with the unchanged approved bundle and settings to resolve again.

All four processes inherit the supplied images' UID 0. Federation creates
`/etc/ramflux/config/node-identity/central-push` in their existing shared
`node-privacy` volume with mode 0700; it writes `state.json` atomically with mode
0600 and binds `handoff.sock` there. Notify/router socket peers must have the
same UID; gateway also needs that UID to read state. Notify publishes policy
statistics alongside the state. Do not override these services to different
users. The socket's own mode is umask-dependent; its private parent and the
peer-UID check enforce access. No new volume or host listener is needed.

Allow outbound UDP from federation to the bundle's edge port and stateful
replies, plus DNS for a DNS host. The centre never dials this node for these
sessions. Keep the ordinary node, username and TURN ports as already configured.
Transport failures leave services running: report retries every 60–66 seconds;
directory doubles from 2 to 300 seconds; push doubles from 2 to 300 seconds with
20% jitter. Admission refusals use longer waits; revoked report keys stop the
report worker until configuration/restart. Certificate-name mismatch is a
transport failure, never a reason to disable certificate verification.

Use the same env file for `up`, `upgrade`, `rollback`, `recover`, `status`, `down`.
`up` can enable central edge on an existing node, including with external
username and TURN. Ordinary settings and existing options must match. Once
enabled, attempts to disable it or change bundle pins/generation/region are
refused before changing state; restore the saved selection. For a failed
enable, remove the new env lines before `recover` to restore the previous
snapshot. Keep the original bundle for subsequent `up`/`upgrade`; status, down,
rollback and recover use saved material. `up` recreates affected containers:
expect a short session interruption. An image rollback preserves central edge;
recover reverses an unfinished configuration transaction. A public configuration
digest labels all four consumers, so Docker Compose also recreates them when
the contents of their bind-mounted TOML change on enable or DNS refresh.

Health is not proof of centre acceptance. Read only these public facts:

* Push: select `updated_at_ms` and `ks_seq` from `central-push/state.json` in
  federation's shared volume. A fresh timestamp proves an accepted push reply;
  a positive sequence indicates a received keyset. Never print `ks` or the file.
* Directory: authenticated `POST /admin/federation/directory`, selecting only
  `enabled`, `seq`, `usable`, `expires_at`; `usable=true` proves a current verified
  snapshot. `node directory snapshot adopted` is the corresponding info log.
* Report: the centre operator confirms an accepted hello for this node. There
  is currently no node-side success log, status field or admin endpoint for it.

Failure log names are `node report: centre unreachable`, `push centre unreachable`,
`node directory: centre unreachable`; admission messages include `node report:
key not admitted; reports paused with back-off`, `push sync rejected; stopped`,
and `node directory: centre rejected the poll`. Inspect event names without
printing peer payloads, signing keys, tokens or complete state files.
`push_keyset_verify` is saved for clients/operators; the node relays the signed
push keyset and does not verify it. Directory verify keys feed the federation's
`node_directory.verify`, with sanction mode `refuse`.

### Optional TURN call relay

For calls across NATs, prepare coturn configuration and TLS files using
[the TURN deployment instructions](turn/README.md), then add to the operator env file:

```sh
RAMFLUX_DEMO_TURN_ENABLED=1
. /etc/ramflux/turn/public.env
RAMFLUX_TURN_CERT_DIR=/etc/ramflux/turn-tls
```

Run the normal `up`, `status`, `upgrade`, `rollback`, `recover` and `down` commands.
The tool includes `compose.turn.yml` in the applied project and snapshots, checks
coturn is running, and retains TURN control on gateway/signaling during upgrades.
Missing prepared config or TLS files refuse startup; preparation and certificate
renewal remain operator tasks. Open UDP/TCP 3478, TCP 5349 and UDP 49160-49659.
The option defaults off and does not change the advertised `DEMO_TURN_PORT` field.

### Optional voice UDP overlay

Set `RAMFLUX_DEMO_VOICE_UDP_PORT=59449` in the operator env file, or append
`--voice-udp-port 59449` to a command; the flag overrides the env value. The port
must be 1024..65535 and distinct from the gateway, relay-client, TURN and loopback mesh UDP ports.
With this option unset, the existing base Compose invocation is unchanged.

The wrapper freezes `deploy/docker-compose.voice.yml` as `compose.voice.yml` in
its state directory and includes it between the base and ownership override.
It writes concrete runtime values for `RAMFLUX_RELAY_VOICE_PUBLIC_ENDPOINT`
(`DEMO_HOST:PORT`) and `RAMFLUX_RELAY_VOICE_UDP_PORT` (`DEMO_BIND_ADDR:PORT`),
plus the relay UDP/control listeners and gateway control endpoint. Only voice UDP
17449 is published at the selected host port; control TCP 17450 stays on the mesh.
Allow the chosen UDP port through the host/LAN firewall separately.

Voice is an optional overlay outside the frozen base identity settings: enabling,
changing or removing it with `up` preserves this project's existing data and keys.
Use the same selection for every invocation (prefer the operator env file).
Repeat `up` after changing it, before any other local command; clearing it and
repeating `up` removes the voice mapping. If the selected voice endpoint/port was
not applied by the last `up`, `status`, `logs`, `down` and `down --purge` stop
before Compose with a clear "run up first" message. Restore the last applied
selection to use those commands without applying the change. A frozen overlay file left behind is ignored when unset.
Local `status` checks the actual gateway/relay voice env and published UDP mapping
alongside service health. This checks configuration, not end-to-end audio delivery;
`status --remote` retains its existing discovery/QUIC checks and does not probe voice.

#### Call authority and operator change list

Voice also needs call signaling authority. In the generated `config/gateway.toml`
and `config/router.toml`, `[mesh.endpoints]` must contain
`notify-authority = "ramflux-notify:18085"`. Notify listens on QUIC/UDP 18085
inside the Compose network (the default `RAMFLUX_NOTIFY_MESH_LISTEN_ADDR`),
separately from its TCP mesh listener on 7443. In `config/notify.toml`,
`[send_authority.origins]` must authorize these exact certificate identities:

```toml
"spiffe://NODE_ID/ramflux-router" = "ramflux-router:17444"
"spiffe://NODE_ID/ramflux-gateway/ramflux-gateway" = "ramflux-gateway:7443"
```

Replace `NODE_ID` with the operator's `DEMO_NODE_ID`; the wrapper renders it
when initializing or upgrading the deploy tree. Existing state is preserved by
`up`: use `upgrade` with a new `DEMO_VERSION` to import corrected templates and
the renderer, following the snapshot procedure below. No public port is needed
for notify authority or voice lease control.

For a controller-operated test node, prepare the following changes before running
the wrapper (the node address, env-file path and version are operator inputs):

1. Retain the last-good snapshot/version and the current firewall rules. Update
   the product deploy tree/images to the selected version with this renderer.
2. Set `RAMFLUX_DEMO_VOICE_UDP_PORT=59449` in the operator env file, retaining
   `DEMO_HOST` as the externally reachable hostname and `DEMO_BIND_ADDR` as the
   intended host interface. Do not advertise loopback for remote clients.
3. For a host whose nftables input policy is DROP, add
   `udp dport 59449 counter accept` in the active input chain before its terminal
   drop/reject, scoped to the intended interface/address. Persist it using the
   host's existing firewall configuration. If container traffic traverses a
   forwarding chain with DROP, authorize that published UDP mapping there too;
   determine the active chain/table names before applying any rule. No TCP 17450
   or notify UDP 18085 should be opened publicly.
4. Apply voice with `up` while the operator file still selects the current image
   version. Only then change `DEMO_VERSION` and run `upgrade --reset-service relay`,
   using the sequence below. A newly selected voice overlay is refused by `upgrade`.
   Check the two authority endpoint entries and
   the two rendered origin identities above. The overlay must set gateway
   `RAMFLUX_RELAY_VOICE_CONTROL_ENDPOINT=ramflux-relay:17450`; relay must have
   `RAMFLUX_RELAY_VOICE_UDP_ADDR=0.0.0.0:17449`,
   `RAMFLUX_RELAY_VOICE_CONTROL_ADDR=0.0.0.0:17450`, and
   `RAMFLUX_RELAY_VOICE_PUBLIC_ENDPOINT=DEMO_HOST:59449`. The wrapper publishes
   host `DEMO_BIND_ADDR:59449/udp` to container `17449/udp`.
5. Run local wrapper `status`, then use two authenticated clients to establish
   ringing, answer and active states, sustain relay authorization beyond 60 s,
   hang up, and verify old credentials stop forwarding. Health/status alone
   does not prove this flow; audio additionally requires a client media engine.

### Operator sequence: version upgrade, relay reset and calls

Use the corrected deploy tree with both old and new images available. Back up the
private operator file and data before starting; keep the existing custody fragment,
node ID, public origin, ports, bind address and identity keys. The selected image
tag is an operator input; a release number alone is not an image tag.

```sh
operator_env=/absolute/path/to/operator.env
new_version=REPLACE_WITH_SELECTED_IMAGE_TAG
voice_port=59449
old_version=$(sh -c '. "$1"; printf "%s" "${DEMO_VERSION:-$DEMO_PROJECT}"' sh "$operator_env")

# Retain the current image version while enabling voice in the saved selection.
printf '\nRAMFLUX_DEMO_VOICE_UDP_PORT=%s\n' "$voice_port" >> "$operator_env"
deploy/scripts/demo-node.sh up "$operator_env"
deploy/scripts/demo-node.sh status "$operator_env"

# The last assignment wins in this trusted shell file. Change only the image tag.
printf '\nDEMO_VERSION=%s\n' "$new_version" >> "$operator_env"
deploy/scripts/demo-node.sh upgrade "$operator_env" --reset-service relay
deploy/scripts/demo-node.sh status "$operator_env"
```

Inspect generated `config/gateway.toml`, `config/router.toml` and
`config/notify.toml` for the authority endpoints and exact node origins above.
Verify the voice listener/control/public endpoints and host UDP mapping with
`status`, then establish a call between two authenticated clients: both must reach
ACTIVE and receive media authorization for the published relay endpoint. Public
health and signed discovery alone do not prove calls.

The reset backs up and removes only `relay.redb` and `trust-snapshot.json`;
it preserves the relay signing key, object bytes, unlisted entries and all volumes.
The immediate rollback target is the old image version **with voice already
applied**. Keep that voice selection for rollback; do not restore a pre-voice
operator file first. If the upgrade fails with a pending transaction, use `recover`
instead of starting another upgrade. After a successful upgrade, rollback is:

```sh
deploy/scripts/demo-node.sh rollback "$operator_env"
printf '\nDEMO_VERSION=%s\n' "$old_version" >> "$operator_env"
deploy/scripts/demo-node.sh status "$operator_env"
```

Rollback restores the selected relay database/cache backup and the old configs,
images and overlay selection. To disable voice afterward, remove every
`RAMFLUX_DEMO_VOICE_UDP_PORT` assignment from the operator file, run `up` with the
restored old version, verify `status`, then remove only the newly added firewall
rule by its retained handle. Never purge volumes or regenerate identity keys.

`up` reuses the existing CA, service certificates, random identity seeds, gateway
v3 issuer certificate, offline-root-signed provider keyring and provider-signed
snapshot. Signing code is shared with the s71/s72 production acceptance fixtures.
It prebuilds the production binaries with `build-prod-images.sh`, builds the thin
runtime images, starts compose with `restart: unless-stopped`, and polls all seven
services until each is running and healthy. The wait defaults to 180 seconds with
a two-second poll interval, configurable from 1 to 3600 seconds. A detected exited,
unhealthy, unchecked or duplicate service fails immediately; a missing or starting
service is retried until the deadline. Failure prints project status and recent
logs, exits nonzero, and retains the project for diagnosis. Compose runs from the
state directory with absolute file paths; neither `--project-directory` nor
`--wait` is used. Normal `down` preserves named volumes and all trust files.
Initialization recovers missing generated trust files using the same saved keys.
`runtime.env` explicitly sets every relay environment variable, including its
30-second refresh interval and internal listener address, plus gateway/federation
path and mode defaults. Required keyring-provider inputs include
`RAMFLUX_FEDERATION_PROVIDER_KEYRING_FILE=/etc/ramflux/federation/provider-keyring.json`
and `RAMFLUX_RELAY_TRUST_SNAPSHOT_CACHE_FILE=/var/lib/ramflux/relay/trust-snapshot.json`.
The gateway's attachment authority calls reach the relay over the compose network:
`RAMFLUX_RELAY_ATTACHMENT_ADDR=0.0.0.0:7443` (relay listener, set on the relay service)
and `RAMFLUX_RELAY_ATTACHMENT_ENDPOINT=ramflux-relay:7443` (gateway, set on the gateway
service). Without the endpoint the gateway refuses every attachment call with
`authority_unavailable`. Both values are written by `up`, so an existing node picks
them up on its next `up`.
The wrapper also supplies the matching `RF_COMPOSE_*` inputs for these concrete runtime values.
The actual-provider regression renders the complete generated project and rejects
unresolved `${...}` expressions anywhere in the result. Run it without a container
runtime, using an installed `podman-compose` (with its Python dependencies):

```sh
DEMO_TEST_PODMAN_COMPOSE=podman-compose \
  python3 -m unittest discover -s deploy/scripts/tests -v
```

For a standalone provider script, set `DEMO_TEST_PODMAN_COMPOSE` to its Python
command instead. The config test uses a stub Podman executable that permits only
`--version`; it cannot start containers. It is explicitly skipped if no provider
is installed or configured. Other lifecycle tests always use fake CLIs.

The keyring and signed snapshot use the read-only `secrets/federation` mount; the
relay creates and persists its verified snapshot cache and anti-rollback state in
`relay-redb`. Ordinary `up` and `upgrade` preserve that cache. Only an explicit
[`upgrade --reset-service relay`](#resetting-relay-state-for-a-stored-format-break)
backs up and resets it. To repair generated runtime settings in an existing
project, run `up` with the original env file: it regenerates `runtime.env` while
preserving identity, signed trust and named volumes; no purge is needed.
Demo trust lasts one year; the helper refuses identities within an hour of expiry.
There is no automatic key rotation. Preserve the private data directory and named
volumes together when backing up; never commit or distribute `identity.json`,
`identity.env`, `runtime.env`, or CA private keys. Only service TLS private keys
are mounted into their respective services; provider/offline signing seeds stay
outside containers.

The persistent `node-privacy` volume holds mode-0600 source-IP admission keys,
shared by configured services of the same node. Preserve it with the node identity
and other named volumes when backing up or rolling back. Reusing the key keeps
source buckets stable across restarts; a replacement key cannot match old buckets.
See [source-IP key storage and upgrade policy](../docs/server-data.md).

Rolling back to a snapshot from before `node-privacy` was introduced restores an
override that does not declare that volume. A subsequent `down --purge` can leave
`${DEMO_PROJECT}_node-privacy` behind with its original `org.ramflux.demo.owner`
label. A fresh setup with a different owner token then refuses the retained volume
as foreign. Keep the existing state and owner token when continuing that node.
For an intentional fresh setup, first stop the old project, preserve the privacy
volume with the old identity backup, and inspect that exact volume with
`podman volume inspect "${DEMO_PROJECT}_node-privacy"` (or `docker volume inspect`).
Verify its owner label against the old private state's `owner.token` and confirm
that no container uses it. Only then remove that exact unused owned volume with
`podman volume rm "${DEMO_PROJECT}_node-privacy"` (or `docker volume rm`) before
starting with the new owner. Do not relabel it, use a global volume prune, or remove
another project's volume. Replacing the key starts new source buckets; old quota
rows still expire naturally. Rollback/purge does not automatically sweep this residue.

The client adds the printed origin, then confirms the node using the expected
public key over a trusted channel. Discovery and prekey HTTP share that origin;
gateway and relay use server-authenticated QUIC with the CA from the signed
discovery record. This wrapper does not provide public HTTPS termination.
When `DEMO_PUBLIC_ORIGIN` is unset, use the plain-HTTP origin only on a controlled
demo LAN: metadata and prekey traffic are visible there, and the SDK's HTTPS-only
prekey probe reports failure. For public deployments, configure an HTTPS reverse
proxy and set `DEMO_PUBLIC_ORIGIN` before initializing a fresh project.
The public federation HTTP listener exposes only client reads. Administration uses
a separate unpublished listener on the Compose network (port 18084). The demo HTTP
port remains the upstream listener when a public HTTPS origin is configured. See [the route inventory](../docs/federation_http.md).

`status` checks all seven container health states, then fetches
`/.well-known/ramflux/client` and verifies its signature, freshness, node
version, and the operator pin from `identity.env`. Remote `status` does the same
fetch and does not need Docker or the host data directory. Neither mode probes
gateway or relay transports, and neither confirms account creation, DM,
attachments, or TURN behavior. Those require the desktop/controller acceptance.

For a LAN check on another machine, use a local env file with the settings above
and this additional public value copied over a trusted channel from the host's
`identity.env`:

```sh
DEMO_EXPECTED_NODE_PUBLIC_KEY=replace_with_public_pin
```

```sh
sh deploy/scripts/demo-node.sh status /path/to/local-demo.env --remote
```

Remote status needs no Docker or host data directory. It verifies the signed
record with `curl`, Python 3's standard library, and OpenSSL 3 (LibreSSL lacks
the required Ed25519 CLI support). Remote status cannot inspect container health.
Neither status mode confirms or changes desktop trust pins.

All seven service images use an exec-form entrypoint, so the service binary is
PID 1 and receives SIGTERM directly. Compose allows five seconds for shutdown;
the configurable `RAMFLUX_SHUTDOWN_GRACE_SECONDS` drain window defaults to one
second and is capped at four seconds. The signal closes listener admission,
cancels background workers, drains tracked requests, joins service roots, runs
the router identity-registry checkpoint, and drops the final store handles before
logging completion. An empty compose override uses the one-second default.

Every managed container, volume and network has a random ownership label. The
wrapper refuses operations when any resource under the requested compose project
has a different/missing owner label. It never prunes, removes images, removes
orphans, or manages other compose projects. A sibling `<data-directory>.lock`
serializes operations; after an interrupted process, check that no wrapper is
running before manually removing a stale empty lock directory. Invoke the wrapper
as the same host user and container engine each time. Provider detection prefers
native Docker with Compose v2, then Podman with standalone `podman-compose`, then
Podman's compose wrapper or the Docker-compatible Podman wrapper. It prints the
selected provider and uses that engine for ownership and health inspection.
Service lookup uses project/service labels rather than `compose ps -q SERVICE`,
which podman-compose 1.3.0 does not filter by service. Inherited remote-engine and
compose overrides are ignored; `XDG_RUNTIME_DIR` is preserved for rootless Podman.
Use the same user's default engine context for every operation.

### Mandatory Compose input preflight (breaking operator migration)

Before **every** Compose invocation (including config, logs and down), run:

```sh
python3 deploy/scripts/compose-preflight.py --provider docker \
  --env-file /path/to/operator.env -f deploy/docker-compose.yml
# Use exactly the same provider arguments and process environment:
docker compose --env-file /path/to/operator.env -f deploy/docker-compose.yml config
```

`${VAR:?message}` is advisory under podman-compose 1.3.0: it can preserve an
unresolved expression and return success from `config`. A successful `config`
alone is not a security check. The enforced controls are preflight refusal of
empty required security settings and unresolved expressions in rendered inputs
(setting names only), followed by independent service startup refusal of unresolved
security settings with `unexpanded environment setting: KEY`. Docker Compose v2
additionally rejects missing `:?` inputs while rendering; preflight reports that
failure as `Compose preflight refused settings: CONFIG_RENDER` without provider
output or input values. With podman-compose 1.3.0, missing or empty trust inputs
can also produce `CONFIG_RENDER` without a setting name: long preserved `:?`
hints may fold across YAML lines and fail the strict rendered-input scan.

Select `docker`, `podman`, or `podman-compose` to match the command that will run.
Preflight invokes that provider with the same Compose options and a config-only
operation, then scans the rendered service environments. The provider therefore
owns `.env`, `COMPOSE_ENV_FILES`, `COMPOSE_DISABLE_ENV_FILE`, project-directory,
and precedence semantics. Docker rendering enables every profile. Podman rendering
enables profiles declared in supported local YAML forms and fails closed on profile
sources it cannot inspect. Stdin Compose files are refused because a later invocation
could consume different input. A render failure is a refusal. The preflight never
starts containers and reports setting names rather than values. Explicit env files
and the inferred project `.env` candidate are also
inspected for legacy-name migration as a best-effort check; that input-level check
does not claim to reproduce provider resolution. For podman-compose, service
`env_file` inputs are scanned separately because its config output does not expand
them. Podman provider `--podman-*` options are refused except for `--podman-path`,
and service secrets with `type: env` are refused because their values cannot be
inspected. The demo wrapper and itest harness invoke preflight automatically;
existing frozen demo projects must be regenerated through their normal `up`
workflow before maintenance commands can pass migration.

Rename the outer inputs according to `deploy/compose-inputs.json` (service
variables **inside containers** retain `RAMFLUX_*`). Legacy names without an equal
new name and conflicting pairs are refused best-effort at the input boundary.
Rendered unresolved expressions, empty required security inputs, and public default
admin secrets found in the rendered and separately scanned inputs are refused with
key names only. Equal dual names support generated env files consumed by other tools.
Remove stale exported legacy names too. Production
Compose now requires explicit federation/router admin tokens, signing and issuer
material, trust/cache paths, node identity, and all advertised client endpoints;
there is no public admin-token fallback. Generate independent random secrets,
provision the matching certificates/trust files, and set every required input
before rendering. Intentional unset/empty production inputs fail closed; this is
an operator-visible security change, not backward-compatible unset behaviour.

Only the explicitly enumerated non-security runtime/tuning keys in
`ramflux_core::environment::OPTIONAL_EXPRESSION_KEYS` may ignore a literal `${…}`
with a key-only warning. Security inputs, including optional credential, privacy,
trust and certificate file paths, fail startup rather than select another key.
Malformed relay metadata budgets fail startup; absence (or an unresolved optional
expression) selects the bounded default. Empty credential paths retain their
existing explicitly-disabled semantics where supported.
All services also refuse the known public admin-token value during startup,
including when launched outside Compose.

### Upgrading or rolling back an existing demo and private admin access

Change only `DEMO_VERSION` in the operator env, then run the explicit upgrade path:

```sh
deploy/scripts/demo-node.sh upgrade /absolute/path/to/demo.env
```

The command builds all seven images, or with `DEMO_PREBUILT_IMAGES=1` first verifies
that all seven versioned images are loaded, have distinct image IDs, and each declares
`RAMFLUX_BIN=ramflux-<service>` in its image environment or label. If both are present,
both must match. Missing, malformed, aliased, or mismatched images are refused with the
offending service names before snapshot/config changes or container recreation. It uses
`--no-build` after validation. The first successful
`up` starts the version history. Every successful `up` or `upgrade` creates a private,
read-only snapshot under `version-snapshots/` containing `owner.json`, `runtime.env`,
`demo-override.json`, the deploy-tree digest, the exact frozen base/voice/admin Compose
files, and every managed input the operation can rewrite: `config/`, `certs/`,
`secrets/`, `.env`, `identity.env`, and `owner.token`. These snapshots therefore contain
private keys, signing seeds, and admin tokens. The state and snapshot directories remain
mode 0700 and snapshot files mode 0400; back up and grant access to the whole tree as
secret material. Publication fsyncs every file and containing directory before the
transaction marker can refer to it. The tool retains the current snapshot plus its
three predecessors and removes older snapshots and abandoned partial captures. It
retains the node identity, CA, seeds, volumes, ports and all other ownership settings,
and prints the canonical rollback command. A plain `up` still refuses a version change.
An upgrade also refuses a missing or newly selected voice/admin overlay, reporting only
the relevant configuration key.

#### Resetting relay state for a stored-format break

The reset list is closed: **only `relay`**, only on `upgrade`, exactly once per
invocation. It selects only `relay.redb` and `trust-snapshot.json` inside the exact owned
`${DEMO_PROJECT}_relay-redb` volume. The volume itself is never removed.
Unknown services, volume names, paths, patterns, repeated flags and reset flags
on other commands are rejected before running any tools. An env variable cannot
enable reset. Stores containing identity, keys, accounts or routing are excluded.

This discards the relay database's object/authorization metadata and payloads,
verified trust cache and anti-rollback state. The same volume also contains
`attachment-authority.seed`, an Ed25519 signing key: it MUST survive. The wrapper
preserves that key, `attachment-objects/`, and every other unlisted entry.
Existing object files can become unreachable when their ledger rows are reset;
preserving their bytes does not promise attachment availability. Use it only for
an explicitly approved stored-format break; retain the old images and the complete private snapshot tree.
A reset interrupts the whole stack and active calls. It does not migrate data.
Ensure enough free disk space for an uncompressed copy of both selected files.
For the next incompatible relay store format (such as removal of v2 relay tokens),
load the selected version's seven images, update only `DEMO_VERSION`, then run:

```sh
deploy/scripts/demo-node.sh upgrade /absolute/path/to/demo.env --reset-service relay
```

Before removing anything, the wrapper checks ownership, snapshots the current
managed files, stops the stack with ordinary Compose `down` (no `--volumes`),
and archives only those two literal files using `tar` from the installed relay
image. Absent files are recorded as absent. Symlinks, directories and hard links
at either target are refused. The helper runs with no network, never pulls an
image, and mounts only the exact relay volume read-only for backup. No extra
image, package or service dependency is needed.
The archive is streamed into `version-snapshots/<version>/<id>/service-state/relay.tar`
(mode 0400 in a private directory), fsynced and SHA-256 checked before removal.
`relay.json` records its digest, exact volume and present file list. Archive
members must be regular files from the same two-name closed list.
`transaction.pending` records backup readiness; the committed `owner.json.state_reset` retains the backup
reference, including across repeated `up`. The wrapper prints the
two exact final file targets, removes only those files, and starts the selected images.
It does not remove or recreate any named volume, identity, key or object directory.
All seven health checks and the signed public probes must pass before commit.

Ordinary `rollback` stops the stack and restores the two selected files,
including bytes, ownership, modes and original absence, before starting the old
images. It preserves the relay signing key and all unlisted files/directories;
all eight named volumes remain intact. No reset flag is used:

```sh
deploy/scripts/demo-node.sh rollback /absolute/path/to/demo.env
```

If upgrade or rollback fails, retain the marker and run the existing `recover`
command (or `rollback` while pending). Recovery restores the pre-operation relay
database/cache as well as files/images: a failed rollback can recover the newer
store. A backup failure never removes the selected files; a missing/corrupt completed
backup refuses restoration. Failed restoration keeps the marker for retry. Keep
old images, including the relay image used as the archive helper, until acceptance.
Rollback discards relay writes made after reset. This option is not a substitute
for a complete node backup; other volumes are not versioned by this tool.

To combine reset with call authority and voice configuration in one version upgrade:

1. Use a release that preserves the call-authority sections through
   `provision-node.sh` and renders their origin identities. The origin renderer
   alone cannot create missing sections; the current generic provisioner omits
   these sections, so call signaling cannot yet be claimed from this sequence.
   With the **old** `DEMO_VERSION` still selected, set `RAMFLUX_DEMO_VOICE_UDP_PORT=59449` and run
   `demo-node.sh up ENV_FILE` first if voice was not already applied. `upgrade`
   refuses a newly selected voice/admin overlay; setting it for the first time
   on the reset upgrade will fail before writes. Retain the prior firewall rules.
2. Allow the selected published UDP port through the operator's existing firewall.
   Set the new `DEMO_VERSION`, then run the upgrade command above; the existing
   `--voice-udp-port 59449` override can be supplied in the same invocation.
3. Verify `mesh.endpoints.notify-authority = "ramflux-notify:18085"` in gateway
   and router, and the exact router/gateway certificate SPIFFE identities under
   notify's `send_authority.origins`, rendered with `DEMO_NODE_ID`. Confirm gateway
   `RAMFLUX_RELAY_VOICE_CONTROL_ENDPOINT=ramflux-relay:17450`, relay UDP/control
   listeners `0.0.0.0:17449` / `0.0.0.0:17450`, public endpoint `DEMO_HOST:59449`,
   and host `DEMO_BIND_ADDR:59449/udp` mapping. Authority/control ports stay private.
4. Run wrapper `status` and verify calls with two authenticated clients. Health and
   mapping checks alone do not establish call signaling, relay authorization or audio.
   For rollback, select the target snapshot's overlay settings first. Because the
   preparatory `up` applied voice to the old version, that immediate rollback target
   also has voice; remove it with an explicit old-version `up` only after rollback
   if returning to the earlier no-voice configuration, then undo the recorded rule.

#### Persistent state inventory

Compose prefixes the following literal names with `${DEMO_PROJECT}_`. Each service
mounts its own store at `/var/lib/ramflux/<service>`. Ordinary upgrades and rollbacks
preserve all of these volumes. The relay reset changes only its two named files.

| Named volume | Owner and contents | Resettable |
| --- | --- | --- |
| `gateway-redb` | Gateway sessions, replay/admission journals, call intents | No |
| `router-redb` | Router identity/account authority, routing, inbox and WAL | No |
| `notify-redb` | Notify encrypted push routes, wakes and send/call authority | No |
| `federation-redb` | Federation forwarding spool, trust/pins and revocations | No |
| `relay-redb` | Relay database, trust cache, **attachment signing key** and object directory | Only `relay.redb` + `trust-snapshot.json`; volume/key/objects preserved |
| `signaling-redb` | Signaling allocation/service state | No |
| `retention-redb` | Retention lifecycle, hold and incident state | No |
| `node-privacy` | Shared privacy and fingerprint keys, mounted by all seven services | No |
| `admin-redb` | **Reserved** for the operator console (NODE-ADMIN-CONSOLE-PLAN-01). Not created by beta Compose | n/a |

#### Reserved names for the operator console

Reserved now, not implemented in beta; no Compose service uses them yet:

- Mesh identity `ramflux-admin` (SPIFFE service id). The router admits it only on the
  per-route caller policy for `POST /mvp6/registration/policy`; other service identities are refused.
- HTTP path prefix `/admin/v1/`.
- Loopback port `18090`, configured through `RAMFLUX_ADMIN_LOOPBACK_PORT`.
- Volume `admin-redb` (see the table above).

Inside `DEMO_DATA_DIR`, `config/` and frozen Compose files are generated deployment
inputs; `certs/`, `secrets/`, `.env` and `identity.env` contain credentials, identity
and signed trust material. They are copied byte-for-byte into file snapshots and
restored on rollback. `owner.token` and `owner.json` bind ownership/settings/history;
`runtime.env` records the applied runtime and overlay selection. The adjacent `.lock`
serializes operations; `transaction.pending` prevents maintenance until recovery.
`version-snapshots/` retains current plus three predecessors, including any relay
archive needed to cross a retained reset boundary. Snapshots are not runtime mounts.
`down` preserves data; `down --purge` explicitly removes the project's volumes and
private data directory. Never use purge to handle an individual format break.

Without custody inputs the node still runs and serves public probes, but accounts
remain `networking_pending` and cannot use contacts, messaging, groups, or calls.
Each `up` prints one `WARNING: custody is not configured; accounts remain networking_pending`
line when custody is absent. To enable custody, provide all three inputs:
`RAMFLUX_CUSTODY_NODE_PUBLIC_KEY` (the independently trusted receiving-node public
key), `RAMFLUX_CUSTODY_NODE_RECORD_FILE` (an absolute host path to its signed
record), and `RAMFLUX_CUSTODY_PROXY_SIGNING_SEED` (the matching node-authorized
gateway proxy seed). Once any is set, a partial configuration refuses before
creating the data directory or performing any transaction or engine action with
`DEMO_CUSTODY_INPUT_MISSING: <key>`; an
unreadable, empty, oversized, or symlinked record reports
`DEMO_CUSTODY_INPUT_INVALID: RAMFLUX_CUSTODY_NODE_RECORD_FILE`. The same checks
apply to first install and an upgrade from a version without custody inputs.
No receiving-node key, record, or proxy signing seed is generated or inferred.
`RAMFLUX_CUSTODY_PROXY_SIGNING_SEED` is forwarded only to the gateway;
receipt mode requires the dedicated node-authorized seed described in
[custody configuration](../docs/custody_networking.md#receiving-node-configuration).

The wrapper keeps a private managed copy of the signed record, mounts it read-only
into the router, and retains the custody public key, configured proxy seed and
`RAMFLUX_CUSTODY_{HANDSHAKE_POOL,AUTHENTICATED_POOL,AUTH_TIMEOUT_MS}` inputs,
`RAMFLUX_CUSTODY_PREAUTH_HANDSHAKES_PER_SOURCE`, and
`RAMFLUX_CUSTODY_CHALLENGES_PER_{IP,PREFIX,NODE}_PER_MINUTE` in
`runtime.env` with their Compose aliases. A version-only upgrade reuses these
retained inputs when the operator env omits them. Replacing or clearing a retained
custody public key or proxy seed refuses with `DEMO_CUSTODY_INPUT_CHANGED: <key>`;
an image upgrade cannot silently replace the receiving-node pin or signing identity.
Rollback and recovery restore
the exact snapshot inputs and record bytes, without consulting the operator's
current custody settings or the original record path. Service startup still
performs signed-record and pool validation; wrapper validation is not a signature
or authorization check.

Authenticated sessions have no per-source or per-principal cap. An empty/unset
`RAMFLUX_CUSTODY_AUTHENTICATED_POOL` now means unlimited; 1–1048576 sets a finite
ceiling. The removed `RAMFLUX_CUSTODY_AUTHENTICATED_SESSIONS_PER_PRINCIPAL` is ignored
with one warning per process. An old configuration with A=512 still starts and
honors 512. For a full finite A, raise or clear that input and restart; the node
reports `node_capacity` with a retry interval. Unlimited capacity is bounded by
process descriptors and memory; startup reserves H * listeners + 512 descriptors
and logs the effective soft limit.

An upgrade retains a finite `RAMFLUX_CUSTODY_AUTHENTICATED_POOL` already in
`runtime.env` when the operator omits the input, and logs a WARN for that retained
ceiling. To return to unlimited, run the upgrade with
`RAMFLUX_CUSTODY_AUTHENTICATED_POOL=` explicitly set to an empty value.

Pre-auth handshakes default to four per source (range 1–4096), independent of
already authenticated sessions. Router-only challenge knobs default to IP=16,
PREFIX=32, NODE=1024 per minute, each in 1–65536. Startup requires IP <= PREFIX <=
NODE. To bootstrap 20 accounts in one window use the complete tuple:

```sh
RAMFLUX_CUSTODY_CHALLENGES_PER_IP_PER_MINUTE=128
RAMFLUX_CUSTODY_CHALLENGES_PER_PREFIX_PER_MINUTE=128
RAMFLUX_CUSTODY_CHALLENGES_PER_NODE_PER_MINUTE=1024
```

Raising IP above 32 also requires raising PREFIX; the same prefix knob applies
to IPv4 /24 and both IPv6 /64 and /48. Malformed/zero/out-of-range settings refuse
startup naming the key. A non-source-preserving forward combines all clients'
pre-auth work into one source: preserve the actual source or raise the knobs
with that shared budget in mind. Headers do not replace transport identity.

BREAKING: refusal frames now carry typed retry scope/time; older strict decoders
reject them. Rebuild node services and clients together. The SDK honors server
waits, while unhinted legacy and daily-reset behavior retain their existing policy.

A same-version `up` accepts a renewed signed record under the retained node pin
and proxy seed. When its bytes change, the wrapper prints
`custody record changed; restarting ramflux-router` and restarts only that service
before health and public probes. Unchanged record bytes do not trigger this restart.
If the restart or probes fail, the pending marker remains for explicit recovery.
A changed proxy seed is applied only by [`rotate-custody`](#apply-a-renewed-custody-credential);
ordinary `up` and `upgrade` keep refusing it.

Rollback restores record and configuration files, but does not restore the
router custody state in `router-redb`. A previously applied record epoch or pin
cannot be undone by restoring older files. When the installed record is newer than
the one in the rollback snapshot (same node id and pin), `rollback` therefore keeps
the installed record and proxy seed, says so, and commits a new snapshot of the
result. Every other file comes from the snapshot. `recover` returns to the last
committed state and never resets the router volume or bypasses record validation.

When transferring prebuilt images, use one image per archive, especially with Podman.
On the source host, set the selected engine and exact version, then save each image:

```sh
engine=podman  # Or docker; use the engine that holds the built images.
version=demo-v2
for service in gateway router notify federation relay signaling retention; do
  image="ghcr.io/ramfluxhq/ramflux-$service:$version"
  "$engine" image inspect "$image" > "ramflux-$service-$version.inspect.json"
  "$engine" save -o "ramflux-$service-$version.tar" "$image"
done
```

Transfer the seven archives and inspection records through a trusted channel. On the
destination host, use its selected engine to load each archive separately:

```sh
engine=podman  # Or docker on the destination.
version=demo-v2
for service in gateway router notify federation relay signaling retention; do
  "$engine" load -i "ramflux-$service-$version.tar"
  "$engine" image inspect "ghcr.io/ramfluxhq/ramflux-$service:$version" \
    > "loaded-ramflux-$service-$version.inspect.json"
done
```

Transfer checklist before changing `DEMO_VERSION` or running `upgrade`:

- Verify seven distinct image IDs on the source host and seven on the destination.
- Compare each service's full image ID between its source and loaded inspection records
  (`Id` or `ID`; ignore an optional `sha256:` prefix). Each pair must match.
- Verify each record's `Config.Env` or `Config.Labels` declares the expected
  `RAMFLUX_BIN=ramflux-<service>`. All declarations must agree with the service name.
- Keep the prior version's images available for rollback/recovery and check them too.
  Do not use a single multi-name `podman save` invocation for these seven archives.

Run the printed `demo-node.sh rollback ENV_FILE` command while retaining the current
env file. Rollback selects the preceding immutable snapshot, restores every managed
file byte-for-byte without consulting the current checkout, verifies that all seven
old images remain available, and recreates the services with `--no-build`. Container
health alone is insufficient: `up`, `upgrade`, `rollback`, and recovery also run the
signed public discovery and application probes through the published origin before
committing their state. After rollback succeeds, restore `DEMO_VERSION` in the operator
env to the printed version; later maintenance commands fail closed while the env and
recorded version differ. Keep previously deployed images and the private snapshot tree
until the upgrade has been accepted. Public discovery/prekeys remain on
`DEMO_HTTP_PORT` (default 59482); neither admin 18084 nor an unintended default host
18082 is published.

If the target snapshot used a different voice or private-admin overlay selection,
first update the operator env to that target selection: set or unset
`RAMFLUX_DEMO_VOICE_UDP_PORT` and `DEMO_ADMIN_LOOPBACK_PORT` exactly as they were for
the target version, then run `rollback`. Rollback validates that explicit selection
against the target snapshot before writing anything and derives its Compose files from
the restored snapshot. If rollback itself fails, explicit recovery derives the source
selection from the restored last-good runtime state.

For a state without snapshot metadata, `up` or `upgrade` first captures and fsyncs the
complete current state and only then publishes `transaction.pending`. For an already
adopted state, the last-good snapshot already exists before the marker is written. If image
recreation, container health, or the public probes fail, the wrapper retains the pending
transaction for explicit recovery. While it exists, all commands other than `recover`
and `rollback` refuse with exit 3 and the transaction ID, without restoring files or
calling Compose. This includes `status --remote`, `down`, `logs`, `up`, and `upgrade`.
Correct the engine or restore the retained old images, keep the same
operator settings (the failed target `DEMO_VERSION` may remain), then run:

```sh
deploy/scripts/demo-node.sh recover /absolute/path/to/demo.env
```

Recovery restores the marker's last-good snapshot, recreates containers with
`--no-build`, verifies container health and the public endpoints, and removes the marker
only after success. Failed recovery keeps the marker for another explicit attempt.
`rollback` with a pending transaction performs this same recovery to the last-good
snapshot; without a pending transaction it selects the preceding version as usual. Never delete the
marker or edit a snapshot to force progress. If the named snapshot is missing or
partial, recovery refuses with the manual path: restore the complete demo data
directory from the operator backup, verify `owner.json`, and only then remove
`transaction.pending`. The adjacent `.lock` is always released on ordinary failures.
After SIGKILL or a host crash the next command reclaims that lock itself, but only when the
recorded process is gone and no other process names the data directory in its arguments.
Otherwise it refuses and lists the processes; a lock without an `owner` file is never
reclaimed. In those cases verify that no demo operation remains, then remove only that lock.

A failed first `up` has no previous version to restore. Its exit-3 diagnostic instead
says ``initial setup failed: run `demo-node.sh recover` to undo it``. Keep the original
operator settings and run `recover` (or `rollback`): the tool stops and removes only
this project's containers and networks after checking their project labels and owner
token. It also removes the project's owned volumes created by that first setup:
retaining their old owner token would prevent a fresh `up`. It then removes the files
created by the failed setup and clears the marker last. Other projects are preserved.
No images or complete
Compose files are needed for this cleanup. A removal failure retains the marker so
the operation can be retried. Successful cleanup prints
``initial setup rolled back; run `up` again`` and leaves the originally empty data
directory ready for another `up`. Resource conflicts are checked before a new
transaction is published; a refused adoption leaves no pending marker.

For temporary administration, set `DEMO_ADMIN_LOOPBACK_PORT=59487` in the operator
env and run `up`. This opt-in binds only `127.0.0.1`, even with a public
`DEMO_BIND_ADDR`, and can be reached through an SSH tunnel. Unset it and run `up`
to remove the mapping. Production installs can use `docker-compose.admin.yml`
with `RAMFLUX_FEDERATION_ADMIN_LOOPBACK_PORT`. Router administration has an independent opt-in, off by default:
set `RAMFLUX_ROUTER_ADMIN_ENABLED=1` in the demo operator env and run `up`.
Device pairing is released for clients (on by default). A node serves pairing and advertises
`device_pairing_v2` only when its operator opts in: set `RAMFLUX_DEVICE_PAIRING_ENABLED=1`
(operator env, `0` or `1`) and run `up`. It requires the custody inputs
(`RAMFLUX_CUSTODY_NODE_RECORD_FILE`) and `certs/node-identity/node-signing.key` (mode 0640 or
stricter), sets the switch on the router and federation only, and mounts that single key file
read-only into the router (`RAMFLUX_ROUTER_PAIRING_NODE_SIGNING_SEED_FILE`, router supplementary
group `RAMFLUX_SECRET_GID`). The router refuses to start when the key is missing, malformed or not
the node identity key; there is no service-seed fallback and the key never enters env or logs.
Pairing HTTP is accepted only as TLS asserted by the public reverse proxy, so the opt-in also
requires an `https://` `DEMO_PUBLIC_ORIGIN` and `DEMO_FEDERATION_STATIC_IP`: one private IPv4 address
inside the compose network (for example `10.89.1.110`). The generator pins the federation to that
address (a compose `ipv4_address`, plus the /24 subnet of the project network whose dynamic `ip_range` is its
upper half `.128/25`, so the address must be host `.2` to `.127` and no dynamically allocated container can
take it; an occupant explicitly pinned to it by other means is not detected). The federation trusts exactly one
proxy address, the one from which connections to the published HTTP port arrive
(`RAMFLUX_FEDERATION_TRUSTED_PROXIES` is derived and refused whenever it is set, pairing on or off):

| Engine and port publishing | Trusted address |
|---|---|
| Docker, rootful | the one gateway that the engine reports for `<project>_default`; `.128`, the start of the dynamic range, while there is no network yet |
| Podman, rootful | `.1`, the gateway Podman gives the network |
| rootless, or a virtual machine | the pinned address of the federation itself |

`up`, `upgrade`, `rollback` and `recover` all derive it again, so an address edited by hand or saved by an
older tool does not survive them (`rotate-custody` does not touch the federation). On Docker the tool refuses a network that reports no gateway, more than one,
or one outside the node's /24 (`DEMO_PAIRING_PROXY_GATEWAY`; nothing is changed). After Compose has run it compares the
gateway again. If it is not the trusted address, `ramflux-federation` is stopped and the command fails with
`DEMO_PAIRING_PROXY_UNVERIFIED`; run `recover`, which reads the address from the network that exists now.

**Docker node with a hand-edited `demo-override.json`.** Earlier versions of this tool trusted `.1` on Docker, and
pairing answered `400 tls required` until the gateway address was added by hand. Keep the network and the edit, switch to
this deploy tree, and run `up` once with the unchanged operator env. If nothing else differs it recreates only
`ramflux-federation`; it replaces the edited list with the one gateway address. Do not add a `gateway` to the generated network: Compose
would then recreate the existing network under the running node.

The origin goes to the federation and the router. An existing `<project>_default` network keeps the IPAM it was created with, so `up` refuses it
(`DEMO_NETWORK_IPAM_MISMATCH`, before any managed state is written) unless its subnet and dynamic range
are exactly the generated /24 and `.128/25`; it is never modified or adopted. Stop the node, remove that
network (`podman network rm <project>_default`, or the same with `docker`) and run `up` again to recreate it. A wrong address fails closed with `400 tls required`.
Because rootless port publishing makes every connection to the published federation HTTP port arrive
from that same peer address, a configured `DEMO_PUBLIC_ORIGIN` (a reverse proxy on this host in front
of the node) always publishes the federation HTTP port on `127.0.0.1` only; the generator refuses a
non-loopback `DEMO_FEDERATION_BIND_ADDR` together with an origin, and refuses trusted proxies unless
that loopback publication holds. The other public ports keep `DEMO_BIND_ADDR`. An nftables accept rule
for the federation HTTP port may stay (the closed loopback binding makes it unreachable); the operator
may also remove it.
Discovery follows the same opt-in: an enabled node advertises `device_pairing_v2` and
`primary_transfer_full_v1`, and a node without it advertises neither.
`RAMFLUX_ROUTER_ADMIN_PORT` defaults to 59488 only when enabled. It must
be 1024–65535 and distinct from the other configured ports. The wrapper refuses
an occupied port before changing managed state, while allowing the existing
owned router's mapping. Disabled ports are neither validated nor written to
`runtime.env`. The enabled selection, port and separate overlay survive
snapshots, rollback and recovery. Set the flag to 0 and run `up` to remove it.

Direct Compose operators explicitly add `docker-compose.router-admin.yml` and
set `RAMFLUX_ROUTER_ADMIN_PORT`; selecting the federation overlay alone
never publishes the router, including on upgrade. The new overlay requires an
explicit port. It binds only loopback TCP and the router still requires a trusted
mesh certificate and its admin token. See
[listener configuration, bounds and SSH commands](../docs/federation_http.md).

For upgrades from tooling older than this snapshot workflow, first save the complete
private state and retain the original checkout and images. Never remove identity or
volumes. The first new-tooling `up` or `upgrade` takes the old state as its first durable
snapshot before publishing a transaction marker.

For the sd001 deployment specifically, retain the existing manual-backup directory
`B`, stage this deploy tree, and run `demo-node.sh up ENV_FILE` with the existing env
unchanged (`DEMO_VERSION=sd001-9a8961a9` and `DEMO_PREBUILT_IMAGES=1`). Confirm that
`owner.json` now has `current_snapshot`, then run local `status` and `status --remote`
with the trusted `qxoGmWD1…` node pin. That adopted snapshot is the rollback target for
the next upgrade. The tooling cannot roll back to the older `sd001-2da4a6d2` state,
which predates snapshot metadata; the retained manual backup `B` is the only rollback
path to that version. The script validates the public connection limit before state or
engine changes.

## Demo custody provisioning

Native accounts need custody to leave `networking_pending`. Public discovery and
health probes alone do not establish account networking. The included
`deploy/scripts/demo-node.sh` consumes the provisioning fragment directly. First
create the demo state and discovery identity with the normal `up` procedure above;
without custody it prints the warning above and leaves accounts pending. Then
provision custody and run `up` again with the same operator settings.
`rf node custody-init` and `rf node custody-renew` are local operator
commands: they do not connect to a daemon or a remote node. On Linux `rf` still refuses
with `socket_path_required` when it has neither `--socket` nor an absolute
`XDG_RUNTIME_DIR`, as in a root shell. Both examples below therefore name a socket
path; these two commands never open or create it.

Custody records use the **existing pinned discovery identity**, not a separate
custody root. Its signing seed is already online because federation signs live
discovery with it. Prefer running the tool on that server so the key needs no
second copy. An operator machine holding an explicitly protected copy can also
run it; securely transfer the generated record and env fragment to the server
and adapt only a separate deployment copy of the fragment for that host's record path.
Never edit an original prepared fragment or its signed record. Never transfer the
node seed to clients, print it, generate a replacement, or claim it is offline-only.
The proxy key is a distinct software Ed25519 credential, not an HSM claim.

Build `rf` with `cargo build -p ramflux-rf --bin rf`. On the server, load the
trusted operator env and the already created private `identity.env`, then run:

```sh
set -a
. /absolute/path/demo.env
. "$DEMO_DATA_DIR/identity.env"
set +a
DEMO_NODE_ID=${DEMO_NODE_ID:-demo.invalid}
rf --socket "$DEMO_DATA_DIR/custody.sock" node custody-init \
  --node-id "$DEMO_NODE_ID" \
  --node-signing-seed "$DEMO_DATA_DIR/certs/node-identity/node-signing.key" \
  --expected-public-key "$DEMO_EXPECTED_NODE_PUBLIC_KEY" \
  --output-dir "$DEMO_DATA_DIR/custody-provisioning" \
  --validity-days 30
cp "$DEMO_DATA_DIR/custody-provisioning/custody-epoch-1.env" "$DEMO_DATA_DIR/custody.active.env"
chmod 600 "$DEMO_DATA_DIR/custody.active.env"
```

The seed path is explicit and must already exist, with the same canonical
base64url seed used by federation. The expected public key must equal its
public key and the independently retained discovery pin. The command refuses
a wrong pin or missing seed. Validity is **1–30 days**, default 30, bounded by
the existing protocol limit; stdout reports the expiry as Unix UTC seconds and
never prints a private seed. Output directories must be owned by the invoking
user with mode 0700; records and env
fragments are 0600. Protect their backups as credentials.

The fragment has exactly `RAMFLUX_CUSTODY_NODE_PUBLIC_KEY`,
`RAMFLUX_CUSTODY_NODE_RECORD_FILE` and `RAMFLUX_CUSTODY_PROXY_SIGNING_SEED`.
Add this line to `/absolute/path/demo.env`, after its `DEMO_DATA_DIR` setting:

```sh
. "$DEMO_DATA_DIR/custody.active.env"
```

Then apply the initial credentials with the included wrapper:

```sh
deploy/scripts/demo-node.sh up /absolute/path/demo.env
```

The wrapper copies the signed record to
`$DEMO_DATA_DIR/secrets/custody/node-record.json` and mounts it read-only at
`/etc/ramflux/custody/node-record.json` inside the router. It sends the matching
proxy seed only to the gateway. Use the generated record together with its
matching seed. The record authorizes `ramflux-gateway`
for this node's audience in `HomeRelayReceipt` mode. No unbound mode is enabled.

Give demo users the published discovery origin, exact `DEMO_NODE_ID` and existing
`DEMO_EXPECTED_NODE_PUBLIC_KEY` through an authenticated operator channel. On each
client, set `DISCOVERY_ORIGIN`, `NODE_ID` and `NODE_PUBLIC_KEY` to those supplied
values, then confirm that same identity with its running local daemon:

```sh
rf node add "$DISCOVERY_ORIGIN"
rf node confirm "$NODE_ID" --pin-source operator --expected-public-key "$NODE_PUBLIC_KEY"
rf node set-default "$NODE_ID"
```

The SDK/desktop node profile uses this discovery pin for custody too; no second
pin or trust channel is introduced.

Prepare renewal **before the deployed proxy's printed signing deadline**. Every
renewal requires the signed record **currently installed on the node**, not a
record from a previous preparation. On the server, use the demo wrapper's managed
copy. Use the `rf` binary that created the node's first record, or a newer one:

```sh
rf --socket "$DEMO_DATA_DIR/custody.sock" node custody-renew \
  --node-id "$DEMO_NODE_ID" \
  --node-signing-seed "$DEMO_DATA_DIR/certs/node-identity/node-signing.key" \
  --expected-public-key "$DEMO_EXPECTED_NODE_PUBLIC_KEY" \
  --output-dir "$DEMO_DATA_DIR/custody-provisioning" \
  --deployed-record "$DEMO_DATA_DIR/secrets/custody/node-record.json" \
  --validity-days 30
```

On an operator machine, retrieve an authenticated copy of that installed record
from the server and name the local copy with `--deployed-record`. The tool checks
its signature against the retained node pin; it does not contact the server to
attest which record is installed. Keep the node seed protected and avoid another
copy by provisioning on the server when possible.

A deployed epoch N produces epoch N+1, linked to that exact deployed record's hash.
Output is an **immutable** `custody-epoch-<N+1>.env` plus its hash-named record in
`records/`. Initial install also retains `custody.env` for compatibility; renewal
never rewrites it. No prepared fragment is ever overwritten or edited. Keep the
provisioning directory at its original path and retain the whole private tree,
including every prepared seed and signed predecessor. Only a separate deployment
copy, such as `custody.active.env`, may be adapted for another host's absolute
record path. Do not move or edit the original provisioning fragments.

Preparing again from the same deployed head refuses with
`DEMO_CUSTODY_ALREADY_PREPARED`. Deploy the existing preparation before preparing
its successor. If an alternative preparation is intentional, add
`--force-new-proxy`: the tool writes another immutable
`custody-epoch-<N+1>-<record-hash>.env`, keeps the original fragment/seed, and still
builds on deployed epoch N. It never silently advances to N+2. Select exactly one
alternative for deployment. After coordinated rotation installs that selected
record, the managed deployed copy permits preparing the next epoch. Forced
`custody-init` on existing output also requires an explicit `--deployed-record`
and follows these same rules; it cannot reset the epoch or infer deployment.

Renewal generates a fresh proxy seed/key id, retains cumulative revocations and
required retiring descriptors, and never extends an old key's signing interval.
Publication fsyncs the record before atomically linking its complete fragment
into place without replacement. The protocol permits at most 16 concurrent/overlap
descriptors; excess retained descriptors are refused rather than discarded.

On Unix hosts (Linux and macOS), inputs are opened without following their final
symlink and type/mode checks use the opened descriptor. Output operations are
relative to held directory descriptors. Keep the output directory and its ancestry
under operator control and stable while running the tool; an absolute path in an
immutable fragment cannot track later directory renames. Platforms without this
Unix filesystem support refuse provisioning rather than use a weaker fallback.

The persistent 0600 `.lock` inode records the owning pid and operation start time
while a kernel advisory lock is held. An idle lock has `pid: null` and is retained
to avoid replacement races. A live owner refuses with
`DEMO_CUSTODY_OPERATION_RUNNING`; a dead owner is reclaimed with
`DEMO_CUSTODY_STALE_LOCK_RECLAIMED`. No process is signalled. A malformed or legacy
lock without readable ownership refuses with `DEMO_CUSTODY_LOCK_INVALID`: only
after independently verifying that no custody operation is running may an operator
remove that exact stale `.lock`. Never remove a live lock. Temporary files are
removed on ordinary error paths; after a killed process, the next exclusive
operation removes abandoned temporary files in this tool's private namespace.

The wrapper can apply changed record bytes under the same retained pin and proxy
seed with a same-version `up`; it restarts the router as described above. This
tool's `custody-renew` also generates a new proxy seed, so that record-only path
does not apply its output.

### Apply a renewed custody credential

`custody-renew` only prepares; `rotate-custody` installs. Until then the deployed
deadline does not move. Run it before `sign_until` of the installed proxy key: after
that time the gateway cannot sign for any device, and no device can connect.

Preconditions: the node is healthy (`status` exits 0), no operation is pending, the
operator env still carries the applied settings, overlays and `DEMO_VERSION` (and the same
`--voice-udp-port`, if you pass it on the command line), OpenSSL 3 is
installed, and the fragment was prepared from the record installed on this node. The
fragment must be a regular file with mode 0600, and the record must not be writable by others;
both must be owned by the user running the tool. Keep the record in its `records/` directory: the
retained predecessor beside it proves the link to the installed record.

```sh
deploy/scripts/demo-node.sh rotate-custody /absolute/path/demo.env \
  --fragment "$DEMO_DATA_DIR/custody-provisioning/custody-epoch-<N+1>.env"
```

The fragment path must be absolute. The operation never prints a seed and does not
change the images. It checks everything first and refuses with the node untouched:

| Refusal | Meaning |
|---|---|
| `DEMO_CUSTODY_FRAGMENT_INVALID` | path, owner, mode or content of the fragment |
| `DEMO_CUSTODY_RECORD_INVALID` | malformed record, bad node signature, or a record from the future |
| `DEMO_CUSTODY_PIN_MISMATCH` | the record belongs to another node id or node key |
| `DEMO_CUSTODY_NOT_SUCCESSOR` | not epoch N+1 of the installed record, predecessor missing, or overlap shortened |
| `DEMO_CUSTODY_SEED_MISMATCH`, `DEMO_CUSTODY_KEY_EXPIRED` | the seed is not the record's active key (a retiring key would not move the deadline), or that key cannot sign now |
| `DEMO_CUSTODY_DEADLINE_NOT_LATER` | the prepared key does not sign longer than the installed one; often an old or test fragment |
| `DEMO_CUSTODY_SPACE` | less than 512 MiB free on the router volume or the data directory, or the router is not running |
| `demo overlay selection changed` | an overlay applied on the node is missing from the env or command line, or the reverse |
| `DEMO_CUSTODY_NOT_INSTALLED` | the node runs without custody; use `up` |
| exit 3, or `demo operation already running` | another operation is pending or running |

It prints both epochs and both signing deadlines, installs the record, then the seed, and recreates the router and the gateway
(`podman-compose` also recreates retention). The new record still authorizes the old
proxy key until that key's own `sign_until`, so either seed matches the new record at
every moment. The reverse, a new seed with the old record, never exists. Clients keep
their accounts, pairings and sessions and reconnect by themselves.

Afterwards replace `custody.active.env` (or whatever supplies the three identity
inputs) with the same fragment. Until then `up` and `upgrade` refuse with
`DEMO_CUSTODY_INPUT_CHANGED`.

**Interrupted.** Run the same command again. It resumes from `transaction.pending` and
ends on epoch N+1. `recover` (or `rollback`) also ends a pending rotation: it
cancels one that has installed nothing yet and brings any other to the same end as a
rerun. A run killed before it published its marker changed nothing; `recover` then only
removes the copied credentials it left. A run killed while Compose replaced the containers can leave a router or
gateway container that was created and never started, on Docker named `<12 hex digits>_<project>-ramflux-router-1`. The
next run removes such a container of this project first; it never removes one that has run. All
other commands refuse with exit 3 meanwhile. `$DEMO_DATA_DIR/custody-rotation/` holds the staged
credentials during the operation; never edit it.

**After a host reboot during a rotation.** The node's containers may all be stopped. A rerun
and `recover` recreate only the router, the gateway and retention, then wait until every
service is healthy, so they fail with `demo health wait failed` while the others are stopped.
List the project's containers:

```sh
podman ps -a --filter label=com.docker.compose.project=<project> --format '{{.Names}} {{.Status}}'
```

Start every one **except** the router, the gateway and retention with `podman start <name>...`:
notify, federation, relay and signaling, plus TURN and the username directory if the node runs
them. Then run the same `rotate-custody` command again.

With Docker, use `docker` in place of `podman`; container names have hyphens
(`<project>-ramflux-router-1`). Docker starts the containers again by itself after a reboot, so
`docker start` is needed only for those that were stopped by hand.

**Refused by the router.** Only when the router's own log shows that it refuses the new
record, the tool puts the previous record and seed back, verifies the node, and exits 1
with `DEMO_CUSTODY_ROTATION_REFUSED`. If the router then refuses the previous record, it
has already stored the new one, and the tool goes forward to N+1 again.

**The router does not start.** A router that stops for any other reason may already have
stored N+1, so nothing is undone and the rotation stays pending. Read the router log, repair
the cause, then rerun the same command or `recover`; both end on N+1.

| Pending with | Cause |
|---|---|
| `DEMO_CUSTODY_ROUTER_NOT_READY` | the router did not start within `DEMO_HEALTH_TIMEOUT_SECONDS` and did not refuse the record |
| `DEMO_CUSTODY_ROTATION_STUCK` | it refused both records, so it probably cannot write its store (full disk) |
| `DEMO_CUSTODY_ROUTER_NOT_REPLACED` | the engine could not remove the old router container; remove it first |

**There is no way back after acceptance.** The router stores the accepted record in
`router-redb` at startup and refuses any older epoch; clients pin the newest record they
have seen in the same way. Therefore:

- **Use only this deploy tree or a newer one on the node after its first rotation.**
  `rollback` of a tree without `rotate-custody` reinstalls record N; the router refuses it
  and no device can connect.
- Epoch N cannot be restored, not by `rollback`, not from a file backup. Never restore an
  older `router-redb` volume for this purpose: clients that saw N+1 would refuse the node.
- The only older part that stays valid is the old proxy seed, under the N+1 record and
  until its own `sign_until`. The tool does not reinstall it.
- A wrong or exposed N+1 credential is replaced by going forward: `custody-renew` from
  the installed record, then `rotate-custody` to N+2.

Do not bypass the tool by editing `runtime.env`, copying a prepared record over the
installed one, deleting state, or resetting the node identity.

### Automatic start after host reboot (Podman)

Node containers use `restart: unless-stopped`. Docker restarts `unless-stopped`
containers automatically when the Docker daemon starts. On Podman (before Podman
5.8.0), the distribution `podman-restart.service` starts only containers with
`restart-policy=always`, so a Podman node's `unless-stopped` containers stay
stopped after a host reboot even when `podman-restart.service` is enabled.

Install a dedicated, project-scoped systemd unit instead of modifying
`podman-restart.service` or converting the Compose stack to Quadlet:

- A dedicated unit never touches containers belonging to other projects or
  services on a shared host (unlike `podman-restart.service`, which acts on every
  `always` container globally).
- It requires no container recreation, no restart-policy change, and keeps
  `demo-node.sh` (`up`, `upgrade`, `rotate-custody`, `rollback`, `recover`)
  unchanged.
- `ConditionPathExists=!<DEMO_DATA_DIR>/transaction.pending` prevents automatic
  startup if the host rebooted mid-transaction (for example during
  `rotate-custody`), leaving the node ready for the recovery steps in
  [After a host reboot during a rotation](#apply-a-renewed-custody-credential).

Replace `<project>` with the Compose project name (for example from
`podman ps --format '{{.Names}}'`, or `com.docker.compose.project` label) and
`<DEMO_DATA_DIR>` with the absolute node data directory path.

**Rootful Podman** (`/etc/systemd/system/ramflux-node-<project>.service`):

```ini
[Unit]
Description=Ramflux node (<project>)
Wants=network-online.target
After=network-online.target
ConditionPathExists=!<DEMO_DATA_DIR>/transaction.pending

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/podman start --all --filter restart-policy=unless-stopped --filter label=com.docker.compose.project=<project>
ExecStop=/usr/bin/podman stop --all --filter restart-policy=unless-stopped --filter label=com.docker.compose.project=<project>

[Install]
WantedBy=multi-user.target
```

Enable for future reboots without disrupting a running node:

```sh
sudo systemctl daemon-reload
sudo systemctl enable ramflux-node-<project>.service
```

**Rootless Podman** (`~/.config/systemd/user/ramflux-node-<project>.service`):
use the same unit file with `WantedBy=default.target` in `[Install]`, enable
lingering so user units start at boot, and enable the user unit:

```sh
sudo loginctl enable-linger "$USER"
systemctl --user daemon-reload
systemctl --user enable ramflux-node-<project>.service
```

When `demo-node.sh down` has removed the project's containers, `ExecStart`
matches zero containers and exits `0`. Do not start `podman-restart.service`
without a project filter on a shared host if unrelated containers must remain
untouched.

### Daily new-principal quotas and operator inspection

Publication admission is durable. Its UTC-day counters reset at 00:00 UTC;
restarting the router does not clear them. A client receiving `Capacity` waits
at least 300 seconds before another attempt. A daily quota can remain exhausted
until midnight, independently of the process-local challenge limits.

The router accepts `RAMFLUX_CUSTODY_NEW_PRINCIPALS_PER_PREFIX_PER_DAY` in
`1..4096`. It caps an explicit value at
`RAMFLUX_CUSTODY_NEW_PRINCIPALS_PER_DAY` (default 256). IPv4 /24 and IPv6 /64
use that value; the wider IPv6 /48 uses `max(32, value * 4)`, also capped at
the global daily limit. Invalid values fail startup. When unset, the old
fair-share policy remains: narrow `min(8, ceil(global / 32))`, wider
`min(32, ceil(global / 32))`. With default global 256, all prefix limits are 8.
For a shared demo network, set prefix 128 and global 1024: IPv4 /24 and IPv6 /64
allow 128 new principals per UTC day, IPv6 /48 allows 512, and the whole node
allows 1024. Existing principals do not spend another daily admission on update.
The independent global per-minute limit remains 16 by default.

In the trusted demo operator env, configure:

```sh
RAMFLUX_CUSTODY_NEW_PRINCIPALS_PER_PREFIX_PER_DAY=128
RAMFLUX_CUSTODY_NEW_PRINCIPALS_PER_DAY=1024
```

The demo wrapper retains these inputs across upgrades and snapshot rollback and
passes them only to the router. Omitted inputs stay absent, preserving the unset
policy. Apply configuration through the normal operator-managed deployment flow.

Enable the private administration overlay as described above (`DEMO_ADMIN_LOOPBACK_PORT=59487`;
router administration defaults to loopback TCP 59488), then inspect the router
through its authenticated mesh admin listener. The route is `POST /admin/custody/budgets`.
The JSON body carries `admin_token` set to `RAMFLUX_ROUTER_ADMIN_TOKEN` from
`identity.env`, and the caller authenticates as the gateway mesh peer. Keep the
token and the mesh certificate operator-only. Do not put the token on a command line.

Use `RAMFLUX_ROUTER_ADMIN_PORT` instead of 59488 when configured.
`DEMO_MESH_PORT` reaches federation and does not serve this router route.
This path is not forwarded by the public gateway.
The JSON result includes `observed_at` and a row per durable daily/minute window,
plus the global lifetime ceiling: `scope`, truncated node-keyed `prefix` hash,
`budget`, `count`, `limit`, and `reset_at` (Unix seconds, UTC). A null reset is a
non-expiring ceiling. Counts belong to the retained window: a reset in the past
means that count no longer applies; inspection never resets, charges, or prunes
receipts. Empty rows mean no principal has yet been admitted. No full source IP
or prefix is returned. Inspect the `publication_daily` prefix row to distinguish
a used venue quota from challenge, minute, or global capacity pressure.

Daily quota refusal frames now carry an optional server-owned UTC reset hint.
Rebuild both clients and node services together: older v3 clients reject hinted
refusals. Clients honor reset hints at most two days ahead, bind persisted deadlines to
the node identity, and display the remaining delay without rewriting the account
on every blocked retry. Out-of-range hints are logged and use only the 300 s
floor. Valid hints wait until the reset (at least 300 s);
other Capacity refusals remain generic. See `docs/custody_networking.md` for the
client contract and `CHANGELOG.md` for the breaking development wire notice.

### Router administration during maintenance

Use `RAMFLUX_ROUTER_ADMIN_ENABLED=1` with `RAMFLUX_ROUTER_ADMIN_PORT` for the
independent loopback router administration listener. The port defaults to 59488
only when this listener is selected. The demo wrapper refuses the obsolete
`DEMO_ROUTER_ADMIN_LOOPBACK_PORT` name, and runtime files carry only the canonical
name. Direct Compose renames `RAMFLUX_ROUTER_ADMIN_LOOPBACK_PORT` to
`RAMFLUX_ROUTER_ADMIN_PORT` without an input alias.

`up`, `upgrade`, `rollback`, and `recover` share enabled-port validation and the
same occupied-port refusal. Maintenance inspects the target snapshot read-only
and checks its port before restoring files or changing the transaction marker.
An already running, owned router with the exact loopback mapping is permitted;
an unrelated listener is refused with guidance to select a free port. A disabled
router admin selection does not validate or save an unused port.


### Session push durability supervision

Router and gateway require an external supervisor restart policy. A router
`fatal_durability_uncertain` line records a fenced uncertain storage outcome and
is followed by process abort; restarting performs the complete durability barrier
before admission. Reference compose files do not install or verify automatic
restart. An upgraded session-push store cannot be opened by an older router.
For rollback isolate the upgraded store, and for restore or damaged WAL follow
[the offline rotation and quarantine procedure](../docs/server-data.md#restoring-router-inbox-state),
including stopping and restarting every serving gateway.
