# Native attachment reader audiences

The single native grant format is `RFG2` with version `2`, carried in `RFC2`.
There is no version-one grant decoder. The owner remains a qualified uploader.
The audience is one byte followed by exactly one payload:

| Tag | Audience payload |
|---|---|
| 1 | Existing qualified device: account anchor, device id/epoch, signing key and home node |
| 2 | A 32-byte Ed25519 public key, with no account, device, group or home fields |

Grant hashes and signatures use `ramflux.attachment.grant.v2` and
`ramflux.attachment.grant.sign.v2`. Registration receipts, content manifests,
payload encryption, retirement and source generations retain their formats.
Opaque audiences may have GET/HEAD/Missing/Renew rights, never owner or Ack rights.

Every `AttachmentCall::Read` contains `operation` (`get`, `head`, `missing` or
`renew`), `capability`, `object_id`, `manifest_hash`, `index`, `offset` and
`length`. Byte fields use unpadded base64url. GET is limited to one network
chunk (524288 bytes) in one encrypted segment. HEAD and Missing require zero
offset/length. Renew carries the exact GET range its source token will name.

Opaque reads additionally require:

```json
{
  "reader_proof": {
    "proof": "<152 canonical RequesterPop bytes, base64url>",
    "signature": "<64-byte Ed25519 signature, base64url>"
  }
}
```

The existing RequesterPop signature domain is retained. Its operation hash binds
the full registered capability digest, object, manifest, right, segment and range
under `ramflux.attachment.reader_operation.v1`. Its forward digest is the complete
capability digest under `ramflux.attachment.reader_capability.v2`; its requester
digest names the registered opaque key. A fresh nonce and a lifetime of at most
30 seconds are mandatory, capped by the verified registration receipt and grant.
Changing any of these fields invalidates the signature.

The gateway omits the authenticated session's requester identity from an opaque
read's relay mesh body. The relay derives the accepted public key from the
source-registered grant, verifies the exact proof, and uses the existing durable
nonce ledger, grant/payload checks and publication lease. Device grants still
require the authenticated requester to equal the qualified device audience.
Both variants use the same reader call and ledger.

HEAD returns one segment's ciphertext length, manifest hash and receipt expiry.
Missing returns its committed/missing status and durable received bitmap. Renew
returns an existing source-signed AttachmentToken bound to the requested GET,
grant hash/epoch, source generation and reader digest. Its expiry is at most
300 seconds and never exceeds the original grant or registration receipt. A token
does not extend payload storage or replace current-grant/retirement checks.

The relay holds its publication lease through response transmission and checks
current authority immediately before writing. Owner upload, grant registration
and retirement continue to require the authenticated uploader. These reader
audiences do not add a group-membership query, a roster grant list or a new
permission for a reader to upload, register or retire an object.
