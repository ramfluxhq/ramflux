# Coturn deployment and call-control handoff

Coturn 4.19.2 is the node's TURN server (BSD-3-Clause, upstream maintained).
The image manifest digest is pinned in `../docker-compose.turn.yml`.
The signaling binary serves credential control only; it does not implement TURN.
The [upstream TURN REST contract](https://github.com/coturn/coturn/blob/4.19.2/README.turnserver)
defines the timestamp username and standard base64 HMAC-SHA1 password.
The issuer uses the existing ring implementation, without implementing a crypto primitive.

On the designated Linux node, prepare a fresh directory outside the checkout and database
volumes, with the node's public address, DNS name and TLS certificate. Do not enable shell
tracing or print the generated configuration. The certificate must cover the public name.

```sh
python3 deploy/turn/prepare.py --output-dir /etc/ramflux/turn \
  --public-host turn.example.org --realm turn.example.org --external-ip "$PUBLIC_IP"
```

Add these lines to the private operator env file already used by `demo-node.sh`:

```sh
RAMFLUX_DEMO_TURN_ENABLED=1
. /etc/ramflux/turn/public.env
RAMFLUX_TURN_CERT_DIR=/etc/ramflux/turn-tls
```

`public.env` supplies `RAMFLUX_TURN_CONFIG_DIR`, `RAMFLUX_TURN_GID` and
`RAMFLUX_TURN_URLS`; it contains no credential. Paths must be absolute and contain
no whitespace or shell/Compose metacharacters. Then run:

```sh
sh deploy/scripts/demo-node.sh up /etc/ramflux/node.env
sh deploy/scripts/demo-node.sh status /etc/ramflux/node.env
```

The tool freezes the shipped overlay as `compose.turn.yml`, labels coturn with the
project owner, and saves its selection and four inputs in `runtime.env` and every
version snapshot. `upgrade`, `rollback` and `recover` preserve those settings;
`status`, `logs` and `down` use the applied selection even if the operator has since
cleared the opt-in. `down` removes coturn along with the node services. A subsequent
`up` with the option off starts the stock node. Keep the option on during upgrades;
change inputs with `up` before upgrading. Enabling it on a running project recreates
services and interrupts sessions. Do not use a separate hand-maintained Compose set.
Missing/unreadable config or TLS files refuse startup. The tool never runs the
preparer, creates secrets, or copies the external TURN/TLS files into snapshots;
retain those directories separately for rollback and recovery. Coturn is checked
for running state (the image has no healthcheck); the seven node services must be healthy.

The protected certificate directory contains `fullchain.pem` and `privkey.pem`. The runtime
private reader group must be able to traverse the certificate directory and read the TLS
files. The preparer creates 0440 secret/config files and a 0750 directory; both containers
join `RAMFLUX_TURN_GID`. Use a dedicated private group on the deployment host.
Install the TLS directory as 0750 and its two files as 0440 for that group.
Certificate renewal and replacing these files are the operator's responsibility;
restart/recreate coturn after renewal and verify the served certificate's expiry.
Allow public UDP/TCP 3478, TCP 5349 and UDP 49160–49659. The 500 relay ports match
`total-quota=500`: the node holds 500 relay allocations, about 125 relayed calls at four
allocations each. `user-quota=20` caps the concurrent allocations of one TURN
credential: a device opens one allocation per usable local interface and TURN transport
(UDP, TCP, TLS), so three interfaces need nine. A call holds up to five allocations on the side
that stays and nine at the peak of a network-change recovery, and every network change leaves one
or two allocations of the old address until their 600 s lifetime ends, so two or three changes
within ten minutes can exceed 12; 20 leaves room for that and for a crashed call. `max-bps=500000` caps each session at 500000 bytes per second (4 Mbit/s;
coturn counts bytes per second); there is no server-wide `bps-capacity`. Host networking
follows the upstream container recommendation; NAT must preserve the relay port mapping. TCP/TLS denotes the
client-to-TURN connection; relay media sockets remain UDP (`no-tcp-relay` disables RFC 6062,
not TCP client connections). Network changes/restart and encrypted media require voice call transport.
Coturn logging is disabled to keep even random credential usernames out of logs. Diagnose with
redacted counters/client results, never credentials, SDP or candidates in logs/pushes.

The overlay drops all capabilities and adds only `NET_BIND_SERVICE`, required by
the pinned image's file capability on `turnserver` even on these high ports.
The generated deny list intentionally omits `denied-peer-ip=::`: coturn treats
zero-valued range endpoints as unbounded, so both `::` and `::-::` match every peer,
including IPv4. The parser accepts an IP or IP-IP range, not a CIDR-only alternative.
See upstream [range matching](https://github.com/coturn/coturn/blob/4.19.2/src/client/ns_turn_ioaddr.c#L481-L507),
[zero address handling](https://github.com/coturn/coturn/blob/4.19.2/src/client/ns_turn_ioaddr.c#L51-L71),
and [deny-list parsing](https://github.com/coturn/coturn/blob/4.19.2/src/apps/relay/mainrelay.c#L2592-L2601).
All other private, loopback, link-local, CGNAT and unique-local deny entries remain.

## voice call transport integration boundary

Method: `POST /calls/v1/relays` (`ramflux_protocol::TURN_CREDENTIAL_PATH`).
The request DTO `TurnCredentialRequest {}` is intentionally empty: there is no call,
selected device, call generation, authorize/close operation or live-call book.
`TurnCredentialFrame {signed_request,body}` is the client contract. The gateway verifies
it against the current authenticated session, including signed method/path/body, replay
and device revocation, using its existing signed-request validator, then forwards
`TurnRelayRequest`. The SDK function `client::call::ice_servers` performs that call outside the account
writer. It caches until 60 seconds before `expires_at` and returns the ICE server list
with `calls.always_relay`. This service does not expose a public socket.

The gateway forwards `TurnRelayRequest {authenticated_account,request:{}}` over the
signaling mesh endpoint using its existing local gateway service certificate. It derives
`authenticated_account` from the session's root commitment, never from client input.
The server checks both SPIFFE node and service; other nodes/services are refused. The
account attestation exists only for rate limiting; it is not encoded into credentials.
The service admits six requests per account per 60 seconds and 600 per node per 60 seconds,
shared across sessions/devices, with monotonic windows and a 4096-account memory bound.
Rate/capacity exhaustion returns HTTP 429; malformed account attestations return 403.
Four fixed workers bound concurrency; TLS handshake and socket I/O have deadlines.
Use `RAMFLUX_SIGNALING_TURN_CONTROL_ENDPOINT` for the gateway's mesh destination.

The success DTO is `TurnCredentials {urls,username,credential,ttl_seconds,expires_at}`.
It returns exactly three URLs: TURN UDP, TURN TCP, and TURN TLS over TCP. The one-hour TTL
is the product's configured lifetime, not a claim about Signal's production values.
Username is `{expiry}:{random_nonce}` and the password is standard base64 HMAC-SHA1.
There are no account/call/device identifiers in it. Credentials are bearer secrets;
coturn does not restrict them to Ramflux calls or revoke them on hangup.

voice call transport's call actor, outside the account writer, calls
`client::call::ice_servers(&SessionContext, &IceAccount, restart)`. Read `IceAccount`
with `ice_account` while the writer is held, then drop the writer before the await.
The cache is per account until 60 seconds before `expires_at`. `restart` refetches
only when that margin has passed. A failed fetch returns direct candidates, unless
`calls.always_relay` is set, which returns `IceServersError::RelayUnavailable`.
`ice_servers_from_turn(&TurnCredentials)` is the only `RTCIceServer` builder: STUN,
then the three TURN URLs with username and credential. `relay_only` maps to
`RTCIceTransportPolicy::Relay` on `IceServers::transport_policy`. Clone the servers
into the peer connection before `IceServers` drops; drop zeroizes the username and
credential. Lock and sign-out clear the cache. Never send credentials to
peers/events/pushes or log responses/errors.
The account setter is `set_calls_always_relay(bool)`, stored in the encrypted account DB
under `calls.always_relay`; absent means false. Accepted-contact checks remain on call
invite/answer authority; obtaining reusable relay credentials does not start a call.

## Removal boundary

Removed: signaling's fake STUN Allocate success, unauthenticated allocation bypass and
nonfunctional ChannelData handler. Its ports are now owned by coturn. Retained consumers:
`apps/ramflux-relay/src/media.rs` uses `SignalingState`, private TURN relay tokens and source
binding; `apps/ramflux-relay/src/voice.rs`, node-core `voice*`, SDK `client/call*` and
`ramflux-media` consume private voice allocations/rebinding. They must move together in
voice call transport. Their existing HMAC-SHA256 token helpers are not coturn credentials.
