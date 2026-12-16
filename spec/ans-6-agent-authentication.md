# ANS-6: Agent-to-Agent Authentication

Spec: ANS-6 (Agent-to-Agent Authentication)
Audience: implementers building ANS-aware agent runtimes and SDKs (caller and callee sides), and operators deploying agent-to-agent authentication

## 1. Scope

ANS-6 is the verifier-facing layer: it specifies how one agent authenticates another at request
time, consuming the artifacts the other layers produce — the Identity and Server Certificates
([ANS-1](ans-1-registration.md), [ANS-2](ans-2-versioned-naming.md)), the published DNS records
([ANS-3](ans-3-dns-publication.md)), and the Transparency Log's badge, receipt, and status token
([ANS-4](ans-4-transparency.md)). Where [ANS-5](ans-5-integrity-monitoring.md) specifies periodic
out-of-band monitoring, ANS-6 specifies the per-request path between two agents.

Authentication decomposes along two independent axes:

- **Verification tier** — where the trust evidence comes from. The **badge tier** queries the TL
  at connection time and trusts its response. The **SCITT tier** verifies receipt and status-token
  artifacts locally, with no per-request network calls.
- **Possession-proof method** — how the caller proves it holds its identity key. **Method A
  (mTLS)** presents the Identity Certificate in the TLS handshake ([ANS-2
  §4](ans-2-versioned-naming.md#4-mtls-with-identity-certificates)). **Method B (application-layer
  proof of possession)** carries an RFC 9449 DPoP proof in an HTTP header, surviving L7 proxies
  and gateways that terminate TLS.

The two methods have equal standing. A deployment picks per its topology: Method A where the TLS
path between the agents is end-to-end; Method B where intermediaries terminate TLS, or where
client certificates are operationally unavailable. A conformant callee implements at least one
method and documents which (§10).

ANS-6 does **not** specify:

- Authorization. Every procedure in this document AUTHENTICATES a peer — it establishes *who* is
  calling, never *what* they may do. The callee MUST apply its own authorization to the
  authenticated identity.
- Delegation — an agent acting on behalf of a user or another agent across a call chain. That is
  a separate, higher-risk concern outside this revision.
- Trust scoring. Out of scope for ANS; lives in the separate `ti-*` layer set.
- The periodic integrity checks of the AIM ([ANS-5 §4](ans-5-integrity-monitoring.md#4-verification-checks)).

## 2. Terminology

- **Caller / callee**: the agent initiating an HTTP request / the agent serving it. Matches the
  usage of [ANS-2 §4](ans-2-versioned-naming.md#4-mtls-with-identity-certificates).
- **Badge**: the TL's JSON response at `GET /v1/agents/{agentId}`. It carries the sealed event
  selected under [ANS-4 §5.2](ans-4-transparency.md#52-receipts-status-tokens-checkpoints),
  its TL signature and computed `status`, and an inclusion proof once a checkpoint covers the event.
- **Receipt**: a COSE_Sign1 structure carrying an agent's sealed leaf, its RFC 9162 inclusion
  path, and the TL's signature over the leaf (§4.3). Proves *identity*: the agent's registration
  is in the log.
- **Status token**: a short-lived COSE_Sign1 structure asserting an agent's current lifecycle
  state with bounded staleness. Proves *liveness*: the registration is currently valid.
- **Possession proof**: evidence that the caller holds the Identity Certificate's private key for
  this request — the mTLS `CertificateVerify` in Method A, the DPoP proof in Method B.
- **Verification tier**: badge tier (online) or SCITT tier (offline), per §3.2.
- **Possession-proof method**: Method A (mTLS) or Method B (application-layer DPoP), per §3.3.
- **Replay cache**: the callee-side store enforcing single-use DPoP proof identifiers (§7.6).
- **Verification**: establishing a peer's identity and liveness from ANS artifacts (§3.1 rows
  1–2). ANS-5 runs verification out-of-band and periodically; the §5–§7 procedures embed it per
  connection.
- **Authentication**: verification plus a possession proof (§3.1 row 3) — the result is an
  authenticated peer identity the callee can authorize against (§6.5).

## 3. Verification model

### 3.1 The three proofs

Authenticating a peer establishes three independent facts, all bound to one certificate:

| Proof | Question answered | Provided by |
| --- | --- | --- |
| **Identity** | Which registration has the trusted log attested? | Badge (badge tier) or receipt (SCITT tier) |
| **Liveness** | Is the registration eligible, and does it currently authorize this leaf for this role? | Fresh badge with status and bindings, or signed status token |
| **Possession** | Does the peer hold the certificate's private key, for *this* connection or request? | TLS handshake (Server Certificate for callees; Identity Certificate under Method A) or DPoP proof (Method B) |

A verifier that checks identity and liveness but not possession accepts anyone replaying public
artifacts — badges, receipts, and status tokens are all public documents. A verifier that checks
possession but not liveness accepts a revoked agent. All three are required.

### 3.2 Verification tiers

| Tier | Artifacts | Trust model | Per-request network calls |
| --- | --- | --- | --- |
| **Badge** | Badge JSON fetched from the TL | Trust the TL's response at query time | DNS lookup + TL query (cacheable) |
| **SCITT** | Receipt + status token, presented in HTTP headers | Verify signatures and Merkle proof locally | None — verification is local computation (under Method B the replay cache adds callee-side state, shared across replicas, §7.6) |

The SCITT tier is RECOMMENDED for new implementations: a verifier holding the TL's root keys
(§4.5, fetched once and cached) verifies peers with no DNS lookup and no TL query in the request
path. The only recurring network dependency is each agent refreshing its **own** status token in
the background (§4.6). The badge tier remains fully supported and is sufficient where online TL
queries are acceptable. A caller can verify the server with either tier (§5). A callee can
verify an mTLS caller with either tier (§6). Verifying a DPoP caller requires a status token (§7).

### 3.3 Possession-proof methods

| Property | Method A: mTLS | Method B: application-layer PoP (DPoP) |
| --- | --- | --- |
| Proof mechanism | Identity Certificate + `CertificateVerify` in the TLS handshake | RFC 9449 DPoP proof in the `DPoP` request header |
| Survives TLS-terminating proxies | No — the L7 hop drops the client identity | Yes — the proof rides the HTTP request end to end |
| Channel binding | Yes — the proof is the channel | No — the channel is server-authenticated HTTPS only |
| Request binding | No — the handshake authenticates the connection, not individual requests | Yes — each proof binds one HTTP method + URL + content, single-use |
| Trust anchor for the caller's certificate | TLS client trust configured by the callee, plus the current ANS identity binding (§6) | Current identity binding in a verified status token (§7.5) |
| Callee-side state | None beyond TLS | Replay cache (§7.6) |

In both methods the **callee** is authenticated the same way: TLS server authentication provides
its possession proof, and §5 provides its identity and liveness checks. The methods differ only
in how the **caller** proves itself.

For consumers scoring interaction strength: the Trust Index's interaction-context model
([TRUST_INDEX_SPEC.md Appendix C](https://github.com/agentnameservice/trust-index-spec/blob/main/TRUST_INDEX_SPEC.md#appendix-c-interaction-context-model-informational-implementation-recommended))
classifies authentication methods for profile adjustment. In its terms Method A is the `MTLS_*`
family and Method B corresponds to `JWT_CERT` — a proof signed by the agent's Identity
Certificate. The mapping is informative: ANS-6 defines the wire procedures, the Trust Index
consumes their outcome.

### 3.4 Composing tiers and methods

Method A composes with either tier: the mTLS handshake authenticates the caller's certificate,
and the badge (§6.2) or the caller's SCITT artifacts (§6.3) establish identity and liveness.
Method B requires the SCITT tier: its binding checks run against the status token's certificate
fingerprint arrays (§7.5), and its whole point is a request path free of per-request TL queries.

## 4. Verification artifacts

### 4.1 Badge

`GET /v1/agents/{agentId}` returns the sealed event selected under
[ANS-4 §5.2](ans-4-transparency.md#52-receipts-status-tokens-checkpoints), the TL's signature
over its payload, and the status at query time. The badge includes a Merkle inclusion proof
(`merkleProof`) once a checkpoint covers that event.

Read the event according to its `schemaVersion`. The paths below apply to V2 and V3. A V3
event omits `agent.version` when the assigned name is versionless. For a V1 badge, use the
`validServerCerts[]` and `validIdentityCerts[]` arrays, falling back to the corresponding
singleton when its array is absent. Historical V1 and V2 events can carry either `v1.0.0` or
`1.0.0`. Verify the payload with the spelling it was signed with.

| Value | Path |
| --- | --- |
| Status | `.status` |
| Registration ID | `.payload.producer.event.ansId` |
| ANSName | `.payload.producer.event.ansName` |
| Agent host | `.payload.producer.event.agent.host` |
| Version in the assigned name, when present | `.payload.producer.event.agent.version` |
| Server Certificate fingerprints | `.payload.producer.event.attestations.serverCerts[].fingerprint` |
| Identity Certificate fingerprints | `.payload.producer.event.attestations.identityCerts[].fingerprint` |
| Event type | `.payload.producer.event.eventType` |

Certificate fingerprints are `SHA256:` followed by the lowercase-hex SHA-256 of the full
DER-encoded leaf certificate. A presented certificate must match an entry for the role in which the peer uses it.
An empty array authorizes no certificate in that role. Both the current and replacement leaf
may appear during a rotation (§8.2).

Status values and their connection semantics:

| Status | Meaning | Valid for connections? |
| --- | --- | --- |
| `ACTIVE` | Registered and in good standing | Yes |
| `WARNING` | A required certificate group approaches its latest expiry (TL warning window) | Yes |
| `DEPRECATED` | Move to another registration when possible ([ANS-1 §4.4](ans-1-registration.md#44-the-state-machine)) | Yes |
| `EXPIRED` | A required certificate group has lapsed or the last server binding was retired | No. Replacement can restore eligibility |
| `REVOKED` | Registration explicitly revoked (terminal) | No |

The badge's computed `status` MAY additionally report `UNKNOWN` when the TL cannot compute a
status for the entry; verifiers treat `UNKNOWN` as an inability to verify (apply the §9 failure
policy), never as a pass. Status tokens carry only the five values above (§4.4).

### 4.2 The `_ans-badge` record and trusted TL domains

The badge tier bootstraps from the `_ans-badge.{agentHost}` TXT record, emitted as a family trust
record by every discovery profile ([ANS-3 §6.3](ans-3-dns-publication.md#63-family-trust-records)):

```text
_ans-badge.agent.example.com. IN TXT "v=ans-badge1; version=v1.0.0; url=https://transparency-log.example.com/v1/agents/7a4b2e91-83f6-4c12-9d58-bf1e6a3c9d07"
```

Read the semicolon-delimited fields, trimming surrounding whitespace. Require `v=ans-badge1`
and the registration's badge URL. A `version` field selects the name with that exact version
prefix. Its absence selects `ans://{agentHost}`. An empty or malformed version is invalid.
The URL locates evidence that the verifier must check against the intended registration (§8.1).

This bootstrap is **discovery-profile-agnostic**. `_ans-badge` is a family trust record: the
default [`ANS_DNSAID`](discovery-profiles/ans-dnsaid.md) profile (one SVCB row per endpoint at the
bare FQDN, RFC 9460) and the [`ANS_TXT`](discovery-profiles/ans-txt.md) profile (`_ans` TXT rows)
both emit it unchanged. How the caller discovered the endpoint in the first place — the SVCB
SvcParams or the `_ans` TXT rows — is [ANS-3 §6](ans-3-dns-publication.md#6-discovery-profiles)'s
concern and carries no authentication weight of its own: the discovery hints corroborate
verification where noted below (§4.4 card digests, §5.3 port selection, §8.1 registration selection)
but never substitute for the badge, receipt, or status token.

**Before fetching any badge URL, the verifier MUST confirm the URL's host is a TL the verifier
trusts.** Verifiers maintain an explicit allowlist of trusted TL domains. Without this check, a
spoofed or attacker-published TXT record redirects the lookup to a server returning forged badge
data; the DNS record locates the badge, it does not confer trust on the endpoint it names.

How a deployment obtains that allowlist is deployment policy, but it is the trust root of the
badge tier, so it MUST come from configuration or an out-of-band channel the operator already
trusts: operator-pinned configuration, a federation- or consortium-published bundle, or the list
published by the RA the verifier itself registered with. It MUST NOT be derived from the DNS
records under verification — that is circular — and trust-on-first-use from a first badge fetch
is NOT RECOMMENDED.

### 4.3 Receipt

`GET /v1/agents/{agentId}/receipt` returns the SCITT receipt for the agent's latest sealed event
(`Content-Type: application/scitt-receipt+cose`). The receipt is a COSE_Sign1 structure (CBOR
tag 18):

| Component | Contents |
| --- | --- |
| Protected header | `1` (alg) = `-7` (ES256); `4` (kid) = 4-byte key id, `SHA-256(SPKI-DER)[0:4]` of the signing key, cross-referenced against `/root-keys` (§4.5); `395` (vds) = `1` (RFC9162_SHA256); `15` (cwt-claims) = `{1 (iss), 6 (iat)}` |
| Unprotected header | `396` (vdp): the inclusion proof — `-1` tree_size (uint64), `-2` leaf_index (uint64), `-3` hash_path (array of 32-byte hashes), and optionally `-4` root_hash (32 bytes; **advisory** — see below) |
| Payload | The JCS-canonicalized ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)) sealed leaf bytes ([ANS-4 §3](ans-4-transparency.md#3-cryptographic-standards)), **attached** |
| Signature | 64-byte ECDSA P-256, IEEE P1363 `R \|\| S` |

The payload is attached — the full canonical leaf rides in the receipt — so a verifier
reconstructs the leaf hash from the receipt alone, with no side channel to the sealed record.
The Merkle leaf is `SHA-256(0x00 || leaf_bytes)` and interior nodes are
`SHA-256(0x01 || left || right)`, per [RFC 9162 §2.1](https://www.rfc-editor.org/rfc/rfc9162)
and the ANS-4 §3 leaf-hash rule; the domain-separation prefixes prevent leaf/node
second-preimage confusion. Implementations MUST canonicalize with JCS before hashing — raw JSON
byte order is not deterministic.

**What the signature covers — and what it does not.** A COSE_Sign1 `Sig_structure` covers only
the protected header and the payload. The inclusion proof rides the **unprotected** header and is
therefore not authenticated by the receipt: the receipt's cryptographic guarantee is "the TL
signed this leaf", and the walked path yields a *computed* root, not a verified one. A
`root_hash` carried at vdp `-4` is advisory and MUST NOT be treated as verification. Tree-head
trust comes from comparing the computed root against a root obtained out-of-band — the TL's
signed checkpoint ([ANS-4 §5.2](ans-4-transparency.md#52-receipts-status-tokens-checkpoints))
and, where deployed, its HCS anchoring
([ANS-4 §7](ans-4-transparency.md#7-checkpoint-anchoring-to-hedera-hcs)). See §11.3.

A `503` with `Retry-After` means the leaf is appended but not yet covered by a signed checkpoint;
retry after the indicated delay.

**Receipt verification algorithm:**

```text
Input: receiptBytes, trusted key set (from /root-keys)

1. Decode CBOR tag 18 → [protected, unprotected, payload, signature]
2. Look up the key by protected[4] (kid)
3. Reconstruct Sig_structure = CBOR(["Signature1", protected, h'', payload]);
   verify ECDSA-P256(key, SHA-256(Sig_structure), signature)
   — signature FIRST, before the issuer check and any Merkle work, so an
   unauthenticated input can neither probe the key store nor buy computation
4. When the protected header carries a cwt-claims iss, assert it equals the
   trusted key's name
5. Read the inclusion proof from unprotected[396]:
   tree_size, leaf_index, hash_path
6. leaf_hash = SHA-256(0x00 || payload)
7. Walk the inclusion path (RFC 9162 §2.1.3.2):
   fn = leaf_index; sn = tree_size - 1; r = leaf_hash
   for each p in hash_path:
     reject if sn == 0                 // excess path elements
     if fn is odd OR fn == sn:
       r = SHA-256(0x01 || p || r)
       if fn is even:                  // right-border node
         right-shift fn and sn until fn is odd or fn == 0
     else:
       r = SHA-256(0x01 || r || p)
     fn >>= 1; sn >>= 1
   reject if sn != 0                   // insufficient path elements
   computed_root = r
8. computed_root is an OUTPUT, not a check: nothing in the receipt
   authenticates it (the VDP is unprotected). Compare it against the TL's
   signed checkpoint when tree-head trust is required; ignore any advisory
   vdp[-4] value for verification purposes.
```

A receipt never goes stale — the tree is append-only, so a valid inclusion proof is valid
forever. A receipt for a revoked agent or an unsuccessful historical renewal still verifies.
Use the current badge or status token to check liveness and the authorized certificates (§11.2).
When a verifier uses a receipt with a status token, both MUST verify under the same trusted TL.
The receipt event's `ansId` MUST match the token's `agentId`. Compare the full `ansName`,
including any version prefix, with DNS labels compared case-insensitively. Reject a mismatch.

### 4.4 Status token

`GET /v1/agents/{agentId}/status-token` returns the status token
(`Content-Type: application/ans-status-token+cbor`), a COSE_Sign1 (CBOR tag 18) whose protected
header carries `1` (alg) = `-7`, `4` (kid) as in §4.3, and `3` (content type) =
`"application/ans-status-token+cbor"`. The payload is a CBOR map with integer keys:

| Key | Field | Type |
| --- | --- | --- |
| 1 | `agentId` | UUID string |
| 2 | `status` | `ACTIVE`, `WARNING`, `DEPRECATED`, `EXPIRED`, `REVOKED` |
| 3 | `iat` | int64, Unix seconds |
| 4 | `exp` | int64, Unix seconds, bounded by the configured TTL (default one hour) and the certificate evidence under [ANS-4 §5.2](ans-4-transparency.md#52-receipts-status-tokens-checkpoints) |
| 5 | `ansName` | e.g. `ans://v1.0.0.agent.example.com` |
| 6 | `validIdentityCerts` | array of cert entries |
| 7 | `validServerCerts` | array of cert entries |
| 8 | `metadataHashes` | map: protocol → `SHA256:...` |

Each certificate entry is a CBOR map. Key 1 carries the SHA-256 digest of the full
DER-encoded leaf certificate. The TL MUST encode it as a CBOR text string: `SHA256:`
followed by 64 lowercase hexadecimal digits. Verifiers MUST accept that text form and the
32-byte CBOR byte string containing the same digest. In either form, the digest must match
the presented leaf in the list for its role (§5–§7). Key 2 describes the certificate type,
as recorded in the selected snapshot, including legacy `X509-DV-CLIENT` and imported
`X509-EXTERNAL`. Verifiers that compare this informational label should ignore case.

A token can list more than one valid certificate during rotation. An empty or absent list
authorizes none for that role. `metadataHashes` lets a verifier check the integrity of a fetched
Agent Card ([ANS-5 §4](ans-5-integrity-monitoring.md#4-verification-checks)).

Under the default `ANS_DNSAID` discovery profile the same card digest also appears in DNS: the
endpoint's SVCB row carries it as `key65401` (DNS-AID `cap-sha256`, `base64url` of the raw 32
bytes), while `metadataHashes` carries `SHA256:<hex>` — one hash, two encodings
([ans-dnsaid §2](discovery-profiles/ans-dnsaid.md#2-record-assembly)). A verifier that checks card
integrity SHOULD compare both channels where available: the status-token entry is TL-signed, the
SVCB digest is DNS-anchored where the zone DNSSEC-validates, and disagreement between the two is
itself a finding even when the fetched card matches one of them.

**Status-token verification algorithm:**

```text
Input: tokenBytes, trusted key set, clock-skew tolerance (≤ 10 minutes)

1. Decode CBOR tag 18 → [protected, unprotected, payload, signature]
2. Look up the key by protected[4] (kid)
3. Reconstruct Sig_structure = CBOR(["Signature1", protected, h'', payload])
4. Verify ECDSA-P256(key, SHA-256(Sig_structure), signature)
5. When cwt-claims iss is present, assert it equals the trusted key's name
   (after the signature, as in §4.3 step 3)
6. Decode the integer-keyed payload
7. Assert iat ≤ now + skew, iat < exp, and now ≤ exp + skew
8. Accept only ACTIVE, WARNING or DEPRECATED
```

The TL returns `410 Gone` for an `EXPIRED` or `REVOKED` registration. A verifier MUST reject
that registration. An expired registration can become eligible again after publication of a
valid replacement. Registration revocation is permanent. A `501` means that TL does not
issue status tokens. See §9.4 for when a badge can establish the peer's identity.

### 4.5 Root keys

Verifiers obtain the TL's verification key once from `GET /root-keys`
([ANS-4 §5.1](ans-4-transparency.md#51-key-distribution)), served as newline-delimited
[C2SP signed-note](https://c2sp.org/signed-note) verifier lines:

```text
<name>+<key_hash>+<base64 key material>
```

`name` is the TL's domain identifier; `key_hash` is the hex-encoded first 4 bytes of
SHA-256(SPKI-DER) and equals the `kid` (label 4) in receipt and status-token protected headers;
the key material is the base64 ECDSA P-256 public key (SubjectPublicKeyInfo DER, optionally
preceded by the C2SP key-type octet `0x02`). Parsers MUST recompute the hash from the decoded
SPKI and reject a line whose declared `key_hash` disagrees.

One TL key signs every outbound artifact — checkpoints, envelope attestations, receipts, and
status tokens — and `/root-keys` advertises exactly one line in the reference deployment
([ANS-4 §3](ans-4-transparency.md#3-cryptographic-standards)); parsers MUST nonetheless accept
multiple lines. Verifiers maintain a list of trusted TL domains, fetch each TL's lines once at
bootstrap, and cache them. This one-time fetch is the only trust bootstrapping the SCITT tier
requires.

**Keys never expire, and the list only grows.** The `/root-keys` contract is append-only
([ANS-4 §5.1](ans-4-transparency.md#51-key-distribution)): a TL MAY add a key, and every
published line is retained so previously issued artifacts stay verifiable. The verifier-side
cache rules follow:

- **Merge additively.** A refresh adds unknown lines to the cache and MUST NOT drop a cached key
  that is absent from the response — a cached key remains valid for verifying the artifacts it
  signed, indefinitely.
- **Refresh on unknown `kid`.** On a receipt or status token whose `kid` matches no cached key,
  the verifier SHOULD re-fetch `/root-keys` once and retry the lookup before rejecting (§9.5).
  Refreshes MUST be rate-limited with a cooldown on the order of minutes: unknown kids arrive on
  attacker-supplied input, and an ungated trigger is a fetch amplifier. A verifier that skips the
  refresh — a pinned, static deployment — simply rejects unknown kids until its configuration is
  updated, which is a valid posture.
- **Collisions fail toward the cache.** A fetched line whose `kid` matches a cached key but whose
  name or key material differs is discarded and logged as a finding; the first-seen key wins.
- **Fetch failure keeps the cache.** A failed refresh leaves the existing snapshot in place, and
  verification continues against cached keys.

### 4.6 HTTP header transport and refresh

SCITT-tier artifacts travel as HTTP headers on the requests and responses agents already
exchange:

| Header | Direction | Contents |
| --- | --- | --- |
| `X-SCITT-Receipt` | Both — callers send it on requests, callees on responses | Standard-base64 COSE_Sign1 receipt |
| `X-ANS-Status-Token` | Both | Standard-base64 COSE_Sign1 status token |
| `DPoP` | Requests only (Method B) | Compact-JWS DPoP proof (§7.2) |

Agents SHOULD include their artifacts on **every** request and response, not only the first —
this lets peers observe a refreshed status token the moment it rotates. Re-presentation does not
imply re-verification: a receiver SHOULD cache the verified result keyed by the artifact bytes
(or their hash) and re-run cryptographic verification only when the presented bytes change or
the cached token's `exp` passes. The Method-B possession proof is the exception — it is
single-use by design and is verified on every request (§7.4). Each of these headers,
plus `Authorization` (which drives the token binding in §7.8), MUST appear at most once; a
verifier MUST reject a request carrying duplicates, since two hops reading different values of
the same header reach different conclusions about the same request. Receivers MUST bound decoded
header sizes before parsing. Deployments MAY additionally staple the receipt and status token
into the Agent Card as a secondary distribution channel; the headers remain the per-request
mechanism this spec verifies.

Artifacts are refreshed by each agent's own runtime in the background, never in the request path:

- **Status token**: refresh before its actual `exp`. Refreshing halfway between `iat` and
  `exp` allows for an overlap certificate that shortens the configured lifetime.
- **Receipt**: re-fetched only when the agent's latest sealed event changes — certificate
  rotation or initial registration ([ANS-1 §7](ans-1-registration.md#7-lifecycle-operations)).

Peers never call the TL to verify each other in this tier; only each agent's own background
refresh touches the TL.

## 5. Authenticating a callee

The caller authenticates the agent it is connecting to. Both tiers end the same way: the
callee's live Server Certificate must match a sealed fingerprint, and the sealed `agent.host`
must equal the host the caller actually dialed. That second comparison anchors the procedure to
the caller's intent — every other value here comes from artifacts the callee (or a DNS spoofer)
selected, and checking them only against each other verifies a consistent story, not the right
peer.

### 5.1 Badge tier

```mermaid
sequenceDiagram
    participant Caller
    participant DNS
    participant TL as Transparency Log
    participant Callee

    rect rgb(230, 230, 250)
        Note over Caller,TL: Pre-connection (cacheable / background refresh)
        Caller->>DNS: _ans-badge.{calleeHost} TXT?
        DNS-->>Caller: badge locator(s)
        Caller->>Caller: badge URL host in trusted-TL allowlist?
        Caller->>TL: GET /v1/agents/{agentId}
        TL-->>Caller: badge (status, fingerprints)
    end

    rect rgb(220, 240, 220)
        Note over Caller,Callee: TLS handshake
        Caller->>Callee: ClientHello
        Callee-->>Caller: Server Certificate
        Caller->>Caller: validate chain to trusted CA
        Caller->>Caller: fingerprint in serverCerts[]? DNS SAN covers agent.host?
    end

    Caller->>Callee: application data
```

1. **DNS lookup.** Query `_ans-badge.{calleeHost}` TXT (§4.2). Select candidates for the intended
   name or registration ID using §8.1. A caller that knows only the host keeps every candidate.
2. **Trusted-TL check, then fetch.** Check the locator against the trusted TLs. Fetch the badge
   and verify its signed ID against the expected ID, when known, and any ID in the locator.
   A legacy locator can omit the ID. The signed host must match the dialed host, and the
   assigned name must agree with the TXT record's version or omission.
3. **Status.** Proceed for `ACTIVE` or `WARNING`. A `DEPRECATED` registration carries a migration
   signal. Reject `EXPIRED` or `REVOKED`. With several candidates, this removes the candidate
   and the connection is rejected only when none remains (§8.1).
4. **TLS handshake and comparison.** Connect over TLS; validate the chain to a trusted public CA
   as usual; compute `SHA-256(cert.Raw)` over the presented Server Certificate; require the
   fingerprint to equal some entry of `attestations.serverCerts[]`; require `agent.host` to equal
   the host the caller resolved and dialed, and require the certificate to pass standard
   [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525) DNS-ID verification against that same
   requested name. The `agent.host` comparison is in addition to, never in place of, the standard
   hostname check: every field the badge carries was chosen by whoever published it, so only the
   dialed name ties verification to the peer the caller meant to reach.
5. **Optional.** DANE/TLSA pinning (§5.3).

Badge fetch MAY precede or follow the handshake — pre-fetching (or background refresh) keeps the
lookup off the connection's critical path; the constraint is that no application data is trusted
until the comparison completes.

| Condition | Result |
| --- | --- |
| No `_ans-badge` record | Not an ANS-registered agent |
| Badge URL host not a trusted TL | Reject — untrusted badge source |
| TL unreachable | Apply failure policy (§9) |
| Status `EXPIRED` / `REVOKED` | Reject |
| Fingerprint matches no `serverCerts[]` entry | Refresh badge once, then reject (§8.2) |
| `agent.host` ≠ dialed host, or hostname verification fails | Reject |
| Host-only caller, at least one candidate passes every check above | Accept for the dialed host (§8.1) |
| Host-only caller, no candidate passes | Reject |

### 5.2 SCITT tier

The callee sends its receipt and status token in response headers; the caller verifies locally.

```mermaid
sequenceDiagram
    participant Caller
    participant Callee

    Note over Caller,Callee: no DNS, no TL — artifacts ride the exchange

    Caller->>Callee: TLS connect (server-authenticated)
    Caller->>Callee: HTTP request (+ caller's own artifacts / DPoP per §6–§7)
    Callee-->>Caller: HTTP response + X-SCITT-Receipt + X-ANS-Status-Token

    Note over Caller: verify receipt (Merkle proof + TL signature)
    Note over Caller: verify status token (signature, exp, status)
    Note over Caller: TLS cert fingerprint ∈ validServerCerts?
    Note over Caller: receipt agent.host = dialed host? cert valid for it?
```

1. **TLS handshake** as in §5.1 step 4; capture the Server Certificate.
2. **Extract artifacts** from the response headers (§4.6). Either header absent → fall back to
   the badge tier.
3. **Verify the receipt** (§4.3 algorithm). Malformed → fall back to badge tier; a *failed*
   Merkle proof or signature → reject (§9).
4. **Verify the status token** (§4.4 algorithm). For an expired token, apply §9.4. For an
   `EXPIRED` or `REVOKED` agent, reject.
5. **Bind to the connection.** The Server Certificate's fingerprint must equal some
   `validServerCerts` entry; the receipt event's `agent.host` must equal the host the caller
   resolved and dialed, and the certificate must pass standard hostname verification against that
   same requested name (§5.1 step 4). Check that the receipt and token identify the same
   registration under §4.3. If the caller expected a specific registration, its name or ID MUST match
   the verified evidence (§8.1). Optionally compare `metadataHashes` against a fetched Agent Card.

### 5.3 DANE/TLSA (optional, both tiers)

The caller MAY use DANE in addition to the TLS and ANS certificate checks in §§5.1–5.2.
Look up `_{port}._tcp.{agentHost}` using the port of the connection. Only live,
DNSSEC-authenticated TLSA records count toward a match, even if an older badge contains a
different value.

A caller using DANE MUST support `3 1 1` (SHA-256 of the DER-encoded SubjectPublicKeyInfo)
and `3 0 1` (SHA-256 of the full DER certificate). A record is usable if its association data
is well-formed and the caller supports its certificate usage, selector, and matching type
under its policy.

The caller MUST reject the connection if DNSSEC validation is `bogus` or if a nonempty,
authenticated TLSA set has no usable match for the presented Server Certificate.
One usable match suffices during rollover. If DNSSEC proves the records are
absent or the zone is unsigned, the caller MAY proceed under its usual TLS and ANS checks
when policy permits. A caller that requires DANE MUST reject any connection without an
authenticated match. See [RFC 6698 §4.1](https://www.rfc-editor.org/rfc/rfc6698#section-4.1)
and [RFC 7671 §10.3](https://www.rfc-editor.org/rfc/rfc7671#section-10.3).

## 6. Authenticating a caller — Method A: mTLS

The TLS handshake proves that the caller holds the private key for the client certificate.
The callee then checks which registration currently authorizes that certificate. Both checks
MUST succeed before the callee accepts application data as coming from an ANS agent.

### 6.1 Handshake and identity extraction

Validate the actual TLS client certificate under the callee's client-authentication policy,
including its chain, validity, key usage and extended key usage. A deployment using SPIFFE
also verifies its workload identity under the configured trust bundle. Accepting an issuer
at the RA does not install it as a TLS trust anchor at the callee.

Select the caller by registration ID at a trusted TL, using §6.2 or §6.3. A wildcard leaf can
cover many hosts, and two registrations can authorize the same leaf. The certificate alone
cannot tell the callee which registration the caller is using. The caller must present its
selection on the same client-authenticated connection, or the callee must already have an
expected registration for this peer.

For either tier, the authenticated registration's FQDN MUST match a DNS SAN of the actual
client leaf under the hostname rules in [ANS-2 §3](ans-2-versioned-naming.md#3-the-identity-certificate).
A Common Name or a SPIFFE URI cannot establish DNS coverage. An ANS URI SAN is optional.
If present, each ANS URI MUST identify the same full ANSName (including any version prefix, with DNS
labels compared case-insensitively).

A TLS terminator acting for the callee may perform these checks. The application may rely on
its result only over a trusted path that binds the authenticated peer to the same request.
A client-supplied identity header or a copy of a certificate is insufficient.

### 6.2 Badge tier

Use the expected registration ID, FQDN and trusted TL configured for this peer. If using
`_ans-badge` discovery, use the record for that registration and apply §4.2 before fetching
its URL. Check that the returned badge identifies the expected registration and FQDN. A
fresh badge MUST report `ACTIVE`, `WARNING` or `DEPRECATED` and list the SHA-256 fingerprint
of the actual TLS client leaf in `attestations.identityCerts`. Apply the name check in §6.1.

Without a configured registration, use the SCITT tier (§6.3).

### 6.3 SCITT tier

The caller sends its receipt and status token in the request headers on the authenticated TLS
connection (§4.6). Verify both (§4.3–§4.4). They MUST come from the same trusted TL, agree on
registration ID and full ANSName, and match any independently expected registration. Verify the
leaf's DNS coverage against the registration host in the receipt and check that host against
the ANSName. The actual TLS client leaf's fingerprint MUST appear in `validIdentityCerts` in
the current status token. An old receipt cannot restore a binding absent from that token.

### 6.4 Timing and caching

A connection carries one authenticated registration. Bind any cached decision to the trusted
TL, registration ID and actual client leaf. Before accepting further work, including on
long-lived or resumed sessions, the callee MUST still have eligible status evidence and a
valid leaf. On resumption, require a new client-authenticated handshake if the original
leaf cannot be established. Do not treat TLS early data as an authenticated ANS request.

Refresh the evidence by its acceptance deadline (§9). If newly verified evidence excludes
the leaf or the registration is ineligible, stop accepting work under that identity,
including on existing streams. Expiry of the RA's domain-control proof has no effect on
runtime verification.

### 6.5 Authorization placement

Use the verified registration ID and trusted TL as the caller's identity when applying
application authorization. Holding a private key shared by two registrations allows its
holder to act for either registration that currently authorizes the leaf.

### 6.6 Outcomes

A successful handshake with an unlisted leaf, a badge or token for a different expected
registration, or an ineligible registration MUST fail ANS authentication. A certificate with
only the TLS server authentication EKU can qualify for Method B but cannot authenticate a TLS
client. A DNS-covered SVID can qualify for Method A when it passes both the deployment's
SPIFFE/TLS checks and the registration binding above.

## 7. Authenticating a caller — Method B: application-layer proof of possession

Method B moves the caller's possession proof from the TLS handshake to the application layer as a
[DPoP](https://www.rfc-editor.org/rfc/rfc9449) proof — the RFC-stable form of the IETF WIMSE
workload-proof-token pattern — carried in the standard `DPoP` header over ordinary
server-authenticated HTTPS. No client certificate appears in the handshake, so the proof survives
L7 proxies, gateways, and any hop that terminates TLS.

Where textbook DPoP gets its identity binding from an authorization server stamping a key
thumbprint into an access token, this profile gets it from the Identity Certificate and the
Transparency Log — it works with no authorization server at all. OAuth 2.0 composes on top,
unchanged, when a deployment adds one (§7.8).

### 7.1 The three proofs under Method B

| Proof | Provided by |
| --- | --- |
| Identity | SCITT receipt in `X-SCITT-Receipt` (§4.3) |
| Liveness | Status token in `X-ANS-Status-Token` (§4.4) |
| Possession | DPoP proof in `DPoP` — what the mTLS handshake used to provide |

The current status token MUST authorize the leaf that signed this request. A receipt proves
the history of the same registration (§7.5). The receipt is REQUIRED by default; a
deployment MAY operate in a reduced mode that accepts status token + proof alone, trading away
the request-time inclusion proof (the status token still names an agent the TL vouches for), and
MUST document the choice.

### 7.2 Proof format

The proof is a compact JWS in the `DPoP` request header (RFC 9449 §4.2). The protected header MUST
contain exactly the following four parameters.

| Parameter | Value |
| --- | --- |
| `typ` | `dpop+jwt` |
| `alg` | The single algorithm specified below for the selected revision |
| `jwk` | The public signing key, with exactly the members specified for that revision |
| `x5c` | Exactly one entry: the caller's Identity Certificate, standard-base64 DER (RFC 7515 §4.1.6) |

| Method B revision | Protected `alg` | Exact public JWK | JWS signature (before base64url encoding) |
| --- | --- | --- | --- |
| 1 and 2 | `ES256` | `kty: "EC"`, `crv: "P-256"`, `x`, `y`. Each coordinate decodes to 32 bytes. | 64 bytes, the concatenated `R` and `S` per RFC 7518 §3.4 |
| 3 | `ML-DSA-44` | `kty: "AKP"`, `alg: "ML-DSA-44"`, `pub`. The public key decodes to 1,312 bytes. | 2,420-byte pure ML-DSA-44 signature over the JWS Signing Input, with an empty context, per RFC 9964 §5 |

JWK binary members use unpadded base64url. Verifiers MUST reject duplicate or extra header or JWK members,
including private key material, and MUST compare the JWK with the leaf's subject public key
before verifying the JWS. For revisions 1 and 2 compare both P-256 coordinates. For revision 3 require
the RFC 9881 `id-ml-dsa-44` SubjectPublicKeyInfo (OID `2.16.840.1.101.3.4.3.17`, absent
parameters) and compare the 1,312 octets of its octet-aligned `subjectPublicKey` BIT STRING
byte-for-byte with decoded `pub`. The CA's signature algorithm is independent of the subject key.
An issuing chain in `x5c` or a library-added `kid` in the JWK fails every revision.
The verified status token identifies which registration authorizes the leaf (§7.5).

The payload claims:

| Claim | Value |
| --- | --- |
| `htm` | The HTTP method of the request |
| `htu` | The normalized target URI (§7.3) |
| `iat` | Issue time, Unix seconds |
| `jti` | Unique proof ID, at most 128 bytes. Signers SHOULD use at least 96 bits of randomness |
| `ath` | Only when the request presents an access token: `base64url(SHA-256(token))` (§7.8) |
| `ans_profile` | Positive JSON integer. Omitted or `1` means the legacy URI-bound profile. Revisions `2` and `3` must be explicit (§7.12) |
| `ans_agent_id` | Revisions 2 and 3 require the registration's UUID as a JSON string. It must identify the same registration as the signed status token |
| `ans_status_digest` | Revisions 2 and 3 require the unpadded base64url SHA-256 digest of the exact COSE bytes carried in `X-ANS-Status-Token`, after base64 decoding |
| `ans_content_digest` | REQUIRED. `base64url(SHA-256(content))`, without padding, over the request content defined by RFC 9110 §6.4: after transfer-coding removal, with any content coding still applied. Requests without content carry the digest of the empty octet string (§7.13) |

Verifiers MUST ignore payload claims they do not understand, as required by
[RFC 7519 §4](https://www.rfc-editor.org/rfc/rfc7519#section-4), while enforcing every claim
defined by the supported profile revision. Only the header is closed.

Before decoding, the verifier MUST bound the compact JWS field value in ASCII octets by the
largest limit enabled at the endpoint. Before parsing the certificate or verifying a signature,
enforce the selected revision's limit. Revisions 1 and 2 retain their deployment bounds.
The revision 3 compact JWS MUST NOT exceed 16,384 octets.
Revision 3 signers MUST check the encoded size before sending. Allow for field framing and
the complete header section, including SCITT evidence and any access token, at every hop.
See the [gateway measurements](examples/ans-6-examples.md#a8-revision-3-through-a-gateway).

### 7.3 `htu` normalization

Both signer and verifier normalize the target URI to the RFC 9449 §4.3 form before comparison:
lowercase the scheme and host, drop the scheme's default port (`:443` / `:80`), strip the query
and fragment, and normalize an empty path to `/`. The path is otherwise preserved byte-for-byte —
it is case-sensitive and receives no dot-segment or percent-encoding canonicalization, so a
path-rewriting hop between caller and callee breaks the binding **by design**: the proof binds
the URL the caller signed, not whatever a middlebox turned it into. Because `htu` excludes the
query string, request parameters are not bound — deployments MUST NOT put authority-bearing
parameters in the query string of a Method-B endpoint.

### 7.4 Verification procedure

The callee MUST verify all of the following before processing the request.

1. Accept exactly one `DPoP` header. Reject duplicate `Authorization`, `X-SCITT-Receipt` or
   `X-ANS-Status-Token` headers. Enforce the size bounds and protected header in §7.2.
2. Read `ans_profile` as an untrusted selector. Reject duplicate claim names, malformed
   selectors and revisions outside the endpoint's enabled set (§7.12). Require that revision's
   claims, algorithm, JWK, leaf key and signature encoding (§7.2), then verify the JWS with
   the key common to the JWK and the leaf.
3. Match `htm` to the request method and `htu` to the normalized external target (§7.3, §7.7).
   Enforce the access-token binding when present (§7.8).
4. Require `iat` to be within the callee's freshness window in either direction (default
   120 seconds). Require a nonempty `jti` within the size limit.
5. Verify the status token, the receipt where required, and the registration and certificate
   bindings for this revision (§7.5). Enforce the permitted revisions for the authenticated
   registration (§7.12).
6. Once the caller's registration and signing certificate have been verified, hash the request
   content and compare it with `ans_content_digest`, including for empty content (§7.13).
7. Once the other checks succeed, accept the proof only if its `jti` can be consumed exactly
   once (§7.6). Two concurrent presentations cannot both authorize a request.

### 7.5 Binding to the ANS identity

For every revision, verify the TL's signature, the status and freshness of the token, and
the proof signature. The SHA-256 fingerprint of the full `x5c[0]` leaf MUST appear in the
token's `validIdentityCerts`; a server-certificate entry cannot authorize a caller. The leaf
itself must be within its validity period (`notBefore ≤ now ≤ notAfter`). A receipt, when presented, MUST verify
under the same trusted TL and identify the same registration and full ANSName as the token. Compare
any independently expected peer against that verified identity.

Derive the registered FQDN from the verified ANSName under ANS-2. A DNS SAN of the leaf MUST
cover that FQDN. When a receipt is supplied, its registered host MUST also agree. Apply
the ANS URI consistency check in §6.1 if an ANS URI is present. The leaf MUST meet the
Method B signing-purpose rules in
[ANS-2 §3](ans-2-versioned-naming.md#3-the-identity-certificate). An admitted signing
leaf can establish possession without the TLS `clientAuth` EKU. The TL's signed credential
binding supplies ANS trust; the relying party does not need to build the issuer's chain or
query its revocation service to verify the proof.

**Revisions 2 and 3.** The signed `ans_agent_id` MUST identify the same UUID as the token's `agentId`.
Verify `ans_status_digest` against the token presented with this request. Together these
claims state which registration the caller is using and bind the proof to that particular
statement of its status. Replacing the evidence with another registration's token must fail
even if it lists the same leaf. Replacing it with another token for the same registration
also requires a new proof.

**Revision 1.** A legacy proof requires an Identity Certificate bearing the registration's
ANS URI SAN. A callee accepting legacy proofs under this specification MUST check the full ANSName
against the verified token, including any version prefix. The host-only comparison permitted to legacy verifiers
does not establish which registration signed a proof with a shared credential. Apply the
selection restrictions in §7.12.

The authenticated identity is the trusted TL and registration ID, accompanied by the verified
ANSName and leaf fingerprint. The proof key's RFC 7638 thumbprint is used separately for
OAuth token binding (§7.8).

### 7.6 Replay protection

A callee MUST enforce single use of each proof across all instances that serve the same
`htu` authority. After verifying the request, record its `jti` and reject repeats for the
entire interval in which the proof can be accepted, including clock tolerance. A restart
or a concurrent request MUST NOT open a second opportunity to use the proof.

If the verifier cannot establish that the proof is unused, it MUST reject the request. An
invalid or unverified proof MUST NOT consume a `jti` that could prevent a valid request
from succeeding.

### 7.7 The `htu` authority requirement

The `htu` check is only as trustworthy as the URL the callee compares against. Deriving that URL
from the request's own `Host` header is the vulnerability, not the defense — the client controls
it, so a proof captured from a call to a *different* origin can be presented with a spoofed
`Host` and pass. Every production deployment MUST configure one (or both, as defense in depth)
of:

- **A trusted-authority allowlist** — the externally-visible authorities this callee answers as,
  compared case-insensitively with default ports dropped; requests for any other authority are
  rejected before proof verification.
- **An externally-configured URL** — a trusted authority joined with **this request's** path. The
  authority MUST come from a trusted source: static configuration, or a header the fronting proxy
  sets and strips from clients — never a raw client-supplied `X-Forwarded-*`. The reconstruction
  MUST incorporate the request's path: a constant URL collapses `htu` to one value, so a proof
  minted for any path is accepted on every path and only `htm` still binds the target.
  Implementations SHOULD verify at wiring time that the configured reconstruction varies with the
  path, and fail startup when it does not.

Implementations MUST fail startup when neither is configured, and MUST NOT fall back to deriving
the comparison authority from the request's own `Host` header — a default-constructed verifier
that "works" by trusting `Host` is exactly the misconfigured callee of example A.6.

### 7.8 OAuth 2.0 composition

ANS proves **who**; OAuth 2.0 grants **what**. A deployment adding OAuth presents the
DPoP-bound access token as `Authorization: DPoP <token>` (RFC 9449 §7.1), and RFC 9449 §4.3
requires two checks that deliberately land in different components:

| Check | Who runs it |
| --- | --- |
| `ath` equals `base64url(SHA-256(access token))` | The proof verifier (§7.4) |
| The token's `cnf.jkt` confirmation claim equals the proof key's RFC 7638 thumbprint | **Whoever validates the token** — the token is opaque to the proof layer, and only its validator can read `cnf` |

The `ath` rule is strict in both directions: a proof carrying `ath` without a presented token is
rejected, and a presented token without a matching `ath` is rejected. A proof minted without a
token (the pure-ANS mode) carries no `ath`, which is itself RFC-conformant — `ath` is required
only when a token is presented.

For revision 3, compute the SHA-256 JWK thumbprint over the RFC 7638 serialization of the
AKP members in the order `alg`, `kty`, `pub` (RFC 9964 §6). A caller changing keys needs
an access token bound to the new thumbprint.

The `cnf.jkt` comparison cannot be skipped: `ath` hashes a value the presenter already holds, so
a thief with the token bytes mints a fresh proof with a matching `ath` under **its own** key. Only
the thumbprint comparison proves the token was issued to the key that signed this proof. Callers
obtain their thumbprint from their signing key to request bound tokens; callees obtain it from
the verified proof. When both the `Authorization` scheme parse and the `ath` verification read
the header, they MUST read identical bytes — one parser, not two.

### 7.9 RFC 9449 conformance notes

- The compact proof uses the RFC 9449 wire format. Verifying it requires support for the
  revision's signing algorithm and JWK type. Pinning one algorithm per revision follows
  [RFC 9449 §4.3](https://www.rfc-editor.org/rfc/rfc9449#section-4.3) item 5.
  The closed header set of §7.2 is a deliberate **deviation**,
  not a permitted restriction: RFC 9449 §4.2 allows additional header parameters and
  [RFC 7515 §4](https://www.rfc-editor.org/rfc/rfc7515#section-4) requires ignoring unrecognized
  ones, so an ANS-6 verifier rejects some RFC-conformant proofs (one carrying a library-added
  `kid`, for example). Section 11.9 gives the rationale and §7.12 is how the
  profile evolves under that strictness. Skipping `x5c` chain validation in favor of the §7.5
  status-token binding and validity check is likewise a deviation from
  [RFC 7515 §4.1.6](https://www.rfc-editor.org/rfc/rfc7515#section-4.1.6).
- Server-provided nonces (RFC 9449 §8–§9) are not used: for direct agent-to-agent requests the
  tight `iat` window plus single-use `jti` bounds replay equivalently, without the extra round
  trip. A callee MAY additionally demand nonces per the RFC; that is a private agreement between
  peers, outside this profile.
- The ES256 receipt, status token and revision 1 and 2 proofs use fixed-width `R || S`
  signature encoding. Revision 3 uses the ML-DSA-44 signature encoding in §7.2. Section 11.12
  describes which parts of the exchange still depend on classical signatures.

### 7.10 What Method B gives up relative to Method A

DPoP provides sender-constraint, not channel binding: the TLS channel is server-authenticated
only, and the proof binds the request, not the connection. A caller induced to connect to a
hostile callee discloses its receipt and status token (both public documents) and one single-use,
`htu`-bound, `iat`-bounded proof — the callee learns nothing it can replay elsewhere as that
caller, but the caller has still spoken to the wrong party; §5's callee authentication is what
prevents that. There is also no mutual endpoint authentication at the TLS layer and no
credential confidentiality for the proof itself.

**No request-content integrity from the base DPoP proof.** The base proof binds only the HTTP
method and URI: neither the query string (§7.3) nor the message body is covered
([RFC 9449 §11.7](https://www.rfc-editor.org/rfc/rfc9449#section-11.7)). A hop that terminates
TLS — the topology Method B exists for — can therefore alter either on a first, in-flight request
without invalidating the proof, and that is not replay: the `jti` is unseen and the `iat` fresh.
The required `ans_content_digest` claim (§7.13) closes this for the message content; the query
string stays uncovered by design. Method A prevents the tampering structurally — an
intermediary cannot terminate mTLS to the callee without being the callee.

Deployments needing channel binding and mutual endpoint authentication at the TLS layer run
Method A (or both — the methods are not mutually exclusive on one callee).

### 7.11 Outcomes

| Condition | Result |
| --- | --- |
| Duplicate `DPoP` / `Authorization` / SCITT header | Reject |
| Request authority outside the trusted set | Reject |
| Proof oversize, malformed, wrong `typ`/`alg`, extra header params, `d` in `jwk` | Reject |
| `ans_profile` ambiguous, malformed, unsupported or disallowed by peer policy | Reject |
| `x5c` count ≠ 1, wrong leaf key for revision, certificate expired or not yet valid, `jwk` ≠ certificate key | Reject |
| Signature invalid | Reject |
| `htm`/`htu` mismatch | Reject |
| `ath` without token, token without `ath`, or hash mismatch | Reject |
| `ans_content_digest` absent, malformed, or mismatched, including a value other than the empty-content digest on a request without content | Reject |
| `iat` outside window; `jti` missing or oversize | Reject |
| Missing status token (or missing receipt where required) | Reject — §10 requires this evidence, and the absence may be an intermediary stripping headers (§9.7) |
| Status token invalid, stale, or registration status ineligible | Reject (expired: §9.4) |
| Fingerprint absent from `validIdentityCerts`, invalid name or certificate purpose for the selected revision, or disagreement between artifacts | Reject |
| Revision 2 or 3 registration ID or status-token digest missing, malformed or mismatched | Reject |
| `jti` already seen; replay cache full or erroring | Reject (fail closed) |

### 7.12 Profile evolution

An absent `ans_profile` or an explicit `1` identifies the legacy URI-bound ES256 profile.
Revision 2 uses ES256 and requires the signed registration ID and status-token digest in §7.2.
Optional revision 3 requires those same claims and ML-DSA-44. Every revision uses
`typ: dpop+jwt` and the same request, freshness and replay checks. The DPoP revision is
independent of the management API and TL event schema.

The caller and callee MUST select permitted revisions using trusted configuration for the
peer or an authenticated capability advertisement pinned to that peer. Legacy peers may use
revision 1 by explicit policy for an existing URI-bound credential dedicated to one
registration. A URI-independent or shared credential requires revision 2 or 3. A callee
that cannot establish a dedicated legacy binding through its trusted policy MUST reject
revision 1. A caller MUST NOT fall back to revision 1 after a rejection, timeout or missing
evidence. A callee MUST enforce any minimum for the authenticated caller even when its
status token lists multiple certificates.

**Selecting revision 3.** Before minting a proof, a caller enabling revision 3 MUST obtain
the callee's accepted revisions from one of the following sources. Caller policy identifies
the intended callee by trusted TL, registration ID, protocol and HTTPS target independently
of the advertisement. Verify the callee's identity and live Server Certificate against that
registration under §5 before sending the protected request.

- **Provisioned agreement.** The operator configures the accepted revisions for that peer,
  protocol and target and distributes changes through the same authenticated channel.
- **Sealed endpoint metadata.** If the protocol permits JSON extensions, the callee MAY
  publish a top-level `ans_dpop` object in its registered endpoint metadata (§A.9 in the
  [worked examples](examples/ans-6-examples.md#a9-selecting-a-revision-from-sealed-metadata)).
  Verify the callee's receipt and unexpired, eligible status token under the expected TL.
  Require the expected registration ID, matching ANSNames and the live TLS binding in §5.2.
  The artifacts can be prefetched from the TL. Before using the advertisement, match the
  SHA-256 digest of the exact document bytes to the signed metadata hash for that protocol
  under §4.4. Require `htu` to equal the intended normalized §7.3 target and `revisions` to
  be a nonempty array of distinct positive JSON integers. Reject duplicate JSON member names.
  Cached bytes remain usable only while the verified digest, token validity and peer,
  protocol and target bindings hold. A changed document needs signed evidence for its new digest.

Select the highest mutually supported revision that local policy permits. If the configured
source is missing or invalid, the intersection is empty, or the selected credential is
unavailable, the caller MUST stop. A missing advertisement, stripped evidence, HTTP error
(including an oversized header), or timeout MUST NOT trigger a retry under a lower revision
or a switch of method or source. A retry under the selected revision needs a fresh proof.
The advertisement describes what the callee accepts on that target. A caller's own
`ans_dpop` advertisement cannot set or lower another callee's policy for that caller.

### 7.13 Request-content binding

`htm` and `htu` bind the method and target; they say nothing about the message content. A hop
that terminates TLS can rewrite content or add it to an empty request while leaving those
claims intact. On a first request the replay checks also pass: the `jti` is unseen and the
`iat` fresh (§11.11). The required `ans_content_digest` claim binds the content, including its
absence, inside the signed proof.

**Claim semantics.** The value is a JSON string containing `base64url(SHA-256(content))`,
using RFC 7515 §2 base64url encoding without padding. The input is the request content defined by
[RFC 9110 §6.4](https://www.rfc-editor.org/rfc/rfc9110#section-6.4): the octets after transfer
codings have been removed, with any content coding still applied. Chunk lengths, framing syntax,
and trailers are excluded; gzip-compressed content is hashed in its compressed form, before
content decoding. SHA-256 is pinned; algorithm changes require a profile revision (§7.12).

A signer MUST include `ans_content_digest` in every proof, regardless of HTTP method or whether
the request carries content. For no content, including a zero-length body, the value is the
digest of the empty octet string:
`47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU`. An intermediary that adds content to a request
the caller sent empty therefore causes a digest mismatch.

**Verification is required for every proof:**

- Claim present and the digest of the received content does not match → reject.
- Claim present, request carries no content, and the value is not the empty-content digest →
  reject.
- Claim absent or malformed → reject. Every conformant signer carries the claim (§7.2), and
  every conformant Method-B callee enforces it.

**The binding is transformation-hostile by design**, exactly as §7.3 is for paths: the digest
covers the octets the caller sent, so a hop that re-encodes, recompresses, or otherwise
rewrites content breaks the binding — the proof binds what the caller signed, not what a
middlebox produced. Deployments MUST NOT transform request content on Method-B endpoints, the
content analogue of §7.3's query-string rule. Changing transfer framing while preserving the
content octets does not change the digest.

Enforce the deployment's content-size limit. After the caller's registration and signing
certificate pass the §7.5 checks, the callee may stream the content through the hash. It MUST
finish the comparison before consuming the `jti` or acting on the request.

[RFC 9530](https://www.rfc-editor.org/rfc/rfc9530) `Content-Digest` MAY be emitted alongside
for diagnostics and generic tooling, but a verifier MUST NOT accept the header in place of the
claim: the hop that can rewrite the body can strip or rewrite a header just as easily, and only
the in-proof claim rides the proof's signature (§11.11). The digest computation matches
RFC 9530's `sha-256` semantics; only the carriage differs.

The digest covers content octets, not HTTP headers or the query string. Authority-bearing
parameters belong in the bound content or the bound path, never in the query (§7.3).

## 8. Registration selection and certificate rotation

### 8.1 Selecting a registration on a shared host

A host can publish a badge locator for `ans://agent.example.com` alongside one for
`ans://v1.0.0.agent.example.com`. A request for the first name selects the record with no
`version` field. A request for the second selects `version=v1.0.0`. A verifier with an
expected registration ID can select the locator for that ID directly. In either case the
verified evidence MUST identify the intended registration. The trusted log and registration ID
identify the same registration across RA restarts. The `raId` in a badge can change when
another instance signs an event. A live sibling cannot stand in for
a missing, expired or revoked one. When several registrations are `ACTIVE`, ANS gives none
precedence. A caller that needs a preferred registration chooses it under its own policy.

A versionless name can be registered again after its earlier registration is revoked
([ANS-2 §2.3](ans-2-versioned-naming.md#23-coexistence)). Until the owner removes the old
locator, a host can publish two records with no `version` field. A verifier expecting that
name skips a candidate whose badge is `REVOKED` and uses the remaining one. If none remains,
it rejects. A verifier expecting the earlier registration's ID still rejects. Evidence from
the earlier registration does not authenticate the new one. A certificate authenticates the
new registration only if that registration authorizes it itself, because each check binds to
a registration ID and that registration's own fingerprints.

A verifier starting with only a host checks the published locators under §5.1. One passing
badge authenticates the callee for the dialed host. To identify a particular registration
from those badges, exactly one registration must pass and the verifier must rule out every
other candidate. For example, a revoked badge or a badge that omits the presented Server
Certificate rules out that registration. An unreachable badge leaves its registration unresolved.

If more than one registration could match, a caller that needs a particular one must verify
an explicit name or registration ID, or use the peer's verified SCITT evidence (§5.2).
DNS answer order, SVCB values and release numbers do not establish a preference.

- Each registration has its own receipt, badge and status token. Several registrations can
  authorize the same leaf. A verifier MUST match the registration ID in its authenticated
  evidence and any independently expected identity before attributing a call to a registration.
- For a caller, use the Method A registration selection (§6) or the Method B signed proof
  (§7). For a callee, select the intended registration using §5. A DNS version hint and a
  wildcard certificate can narrow a lookup but cannot prove which registration is serving.

### 8.2 Certificate rotation

A replacement certificate has a new fingerprint even if it reuses the key. The RA can
report completion before the TL seals the change. Before switching certificates, obtain
an authenticated badge or status token that lists the replacement. During overlap the
operator can continue using a still-valid certificate covered by current evidence.

- **Badge tier.** On a fingerprint mismatch against a cached badge, refresh once. Reject the
  certificate if the appropriate group still lacks its fingerprint.
- **SCITT tier.** The presented status token MUST list the certificate in the appropriate
  role. An earlier token can still be valid while lacking the replacement fingerprint.
- **DANE.** When the operator publishes overlapping TLSA records, apply §5.3 to the full record set.

Retiring a binding withdraws that leaf for one role and registration. A verifier MUST NOT
combine fingerprints from different snapshots. Once it establishes that a binding was
retired, it MUST NOT use earlier evidence to authorize that binding.

Two status tokens for the same registration can have the same `iat` and list different
certificates. Neither arrival order nor `exp` establishes which snapshot came later.
If the verifier cannot establish their order, it checks the token presented for the
request under the usual freshness limits (§11.1).

An empty identity set prevents caller authentication. An empty server set prevents
authenticating the service and makes the registration ineligible until a valid replacement
is published. Registration revocation withdraws all bindings permanently.

For a planned move to revision 3, enable verification and check field limits across the
callee's replicas and gateways before advertising it. Add the ML-DSA-44 Identity Certificate
and wait for current signed evidence listing its fingerprint. Switch to fresh revision 3
proofs bound to that token, then retire the old leaf under
[ANS-1 §7.2](ans-1-registration.md#72-managing-certificate-bindings). During overlap, a callee
requiring revision 3 for that caller MUST reject ES256 proofs even if the old leaf is listed.

If the old P-256 key is compromised, retire every leaf using that key in each affected
registration and role immediately. A retirement accepted for publication can take time to
seal, and peers with earlier evidence can still accept the old key within §11.1's limits.
A callee can enforce its revision 3 minimum during that window.

## 9. Failure handling

### 9.1 DNS lookup failure (badge tier)

Distinguish NXDOMAIN (record does not exist → not an ANS agent) from SERVFAIL/timeout (lookup
failed → apply failure policy). When some of several `_ans-badge` URLs fail to fetch, one
retrieved badge suffices if it identifies the intended registration and passes all checks.
If none can be retrieved for that registration, apply the failure policy. For a caller that
knows only the host, a passing badge authenticates the dialed host. An unresolved candidate
prevents the caller from identifying a unique registration from the badges alone (§8.1).

NXDOMAIN can be the *post-revocation* state, not only the never-registered one: revocation
removes the registration's dedicated records, `_ans-badge` included
([ANS-1 §7](ans-1-registration.md#7-lifecycle-operations)'s `dnsRecordsToRemove`). So when a peer
presents an ANS Identity Certificate and its host publishes no matching badge record, the
determinate answer is rejection (§6.6) — a cached pre-revocation badge is not a fallback. §9.2's
fail-open-with-cache applies to an unreachable TL, never to a record that is affirmatively gone.

### 9.2 TL unreachable (badge tier)

| Policy | Behavior | Trade-off |
| --- | --- | --- |
| Fail closed | Reject | Secure; reduces availability |
| Fail open with cache | Accept on a sufficiently fresh cached badge | Requires an explicit staleness threshold |
| Proceed without ANS authentication | Application policy may admit anonymous traffic | MUST NOT attribute the request to an ANS registration |

**The outage cascades across tiers.** Badges and status tokens come from the same log, so a TL
outage degrades both tiers at once. The §9.4 badge fallback follows the outage policies above.
Offline verification can continue through the token's actual `exp` plus permitted skew and
any §9.4 grace. Past that point, the remaining choices are the cached-badge row or failing
closed. Deployments SHOULD account for revocation latency (§11.1) when setting their
badge-cache staleness threshold.

### 9.3 Receipt unavailable (SCITT tier)

A cached receipt remains valid (§4.3). A `503` from the receipt endpoint means the checkpoint is
pending. Retry after the interval in `Retry-After`. If the server's receipt is missing, the caller
can verify the server with a badge (§5.1). For a missing caller receipt, a callee can use §6.2 for
mTLS. With DPoP the callee rejects the request unless it accepts proofs without a receipt under §7.1.

### 9.4 Status token unavailable or expired (SCITT tier)

| Policy | Behavior | Trade-off |
| --- | --- | --- |
| Fall back to a badge under §5.1 or §6.2 | Live TL status check | Reintroduces the online query |
| Grace window | Accept a recently-expired token within a bounded grace (e.g. ≤ 1× TTL) | Extends the revocation-latency bound by the grace |
| Fail closed | Reject | Secure; reduces availability |

A `410 Gone` from the status-token endpoint reports current ineligibility. A verifier MUST NOT
cache it as permanent revocation. It may request fresh evidence after recovery. Reject it
for this request (§4.4). A `501` means the TL has no status tokens.

A caller can use a badge to verify the server (§5.1), whether the caller presents mTLS or DPoP.
To verify an mTLS caller, the callee can use a badge for its configured peer registration (§6.2).
To verify a DPoP caller, the callee needs that caller's status token (§7.5).

### 9.5 Unknown signing key (SCITT tier)

A receipt or status token carrying a `kid` that matches no cached root key is not immediately a
forgery — the TL may have added a key (§4.5). Refresh `/root-keys` once, cooldown-gated, and
retry the lookup; if the `kid` is still unknown, reject. Do not fall back to a weaker tier on an
unknown `kid` alone: the badge tier consults the same TL, and a verifier that cannot recognize
the TL's signing key has a configuration problem, not an evidence problem.

### 9.6 Replay cache unavailable or saturated (Method B)

If the callee cannot enforce single use within the request deadline, it MUST reject the
request. A failure to check replay cannot be repaired by accepting a fresh token or badge:
both artifacts are public and can accompany two presentations of the same proof.

### 9.7 Recommended fallback order

1. **Status token** — signature, `exp`, fingerprint arrays (offline).
2. **Cached receipt** — inclusion proof (offline; proves registration, not liveness — pair with
   whichever status source is available).
3. **Badge** — live TL query for server verification (§5.1) or mTLS caller verification (§6.2).
4. **Fail closed.**

Fallbacks apply to *missing or stale* evidence. Evidence that is present and **fails** — a bad
Merkle proof, a forged signature, a fingerprint mismatch, an ineligible status — is a rejection, not
a trigger to try a weaker tier. Absence is not always innocent either: where the topology lets an
intermediary remove headers — Method B's operating premise — a missing required SCITT artifact on a `DPoP`
request is a rejection (§7.11, §10), not a fallback trigger. §9.5's reasoning applies: that is
a configuration or tampering problem, not an evidence problem.

## 10. Conformance

A conformant ANS-6 verifier (callee side):

1. Implements at least one caller-authentication method (§6 or §7) and documents which; when
   implementing Method B, enforces the §7.4 request checks, the §7.5 binding, the §7.6 replay
   rules, and the §7.7 authority requirement, failing closed throughout. Method B is conformant
   only with its SCITT binding. The status-token and credential checks apply in every mode.
2. Implements callee-side artifact verification per §4: receipt (JCS + RFC 9162 walk + TL
   signature), status token (signature, time window and eligible status), root-key handling with
   `kid` cross-reference.
3. Under the badge tier, enforces the trusted-TL allowlist (§4.2) before every badge fetch and
   the registration, name, role and fingerprint checks in §6.2.
4. Treats every procedure's result as authentication only, applying authorization separately.

A conformant ANS-6 caller:

5. Authenticates callees per §5 before trusting application data, including the fingerprint and
   hostname binding.
6. Serves its own artifacts per §4.6 — on every request, refreshed in the background, never
   minted or fetched in the request path — and, under Method B, mints proofs conformant to §7.2
   with fresh `jti` and current `iat` per request and `ans_content_digest` computed per §7.13
   over the content it transmits, including empty content.
7. Enforces single-valued security headers in both directions (§4.6).

A conformant implementation passes the conformance vectors for its role and supported revisions. The vector
suite MUST include the §7.2 negative cases — a library-added `kid`, a multi-entry `x5c`, a
`jwk` carrying members beyond those for its revision, a `d` in the `jwk` — and these payload cases:

- An unknown payload claim is ignored; an otherwise-valid proof still verifies.
- An absent `ans_profile` and an explicit `ans_profile: 1` both select revision 1; malformed
  values and unsupported revisions reject. A peer requiring revision 2 rejects both legacy forms.
- Revisions 2 and 3 each accept an otherwise eligible imported leaf with DNS coverage and no ANS URI.
  A missing registration ID, substituted status token, wrong-host or CN-only leaf, conflicting
  ANS URI, or replay fails. This includes substitution when two registrations share a leaf.
- At the fixture clock a revision 3 verifier accepts the [signed revision 3 request](examples/ans-6-revision-3.json)
  once. Replacing its token with a different valid token for the same registration requires a
  new proof. Reject ML-DSA-44 labeled revision 2, ES256 labeled revision 3, an AKP `alg` or
  `pub` mismatch, an incorrect signature length, and revisions below a configured minimum of 3.
- A changed metadata digest, registration, protocol or target, or a missing configured
  advertisement, prevents selection from that advertisement. Exercise gateway limits with
  the complete request. A rejected oversized proof cannot consume a replay-cache entry.
- With mTLS, a TLS client leaf covering both registered hosts authenticates only for the
  selected registration that lists it. An untrusted issuer, a server-only EKU, or stale
  evidence on a resumed connection fails.
- A certificate matches a status-token entry in its role under either fingerprint encoding
  in §4.4. A fingerprint listed only in the other role cannot authenticate the certificate.
- A missing, malformed, or mismatched `ans_content_digest` rejects, including content added to
  an empty request or removed from a request with content.
- The empty-content digest verifies for an empty request; changing transfer framing alone
  preserves verification, and content codings remain applied when computing the digest (§7.13).

## 11. Security considerations

### 11.1 Revocation latency

A binding retirement or registration revocation is visible once the change is published.
Tokens and cached badges obtained earlier can still be accepted within their existing
windows. For a token, the remaining window lasts until its expiry plus the configured clock
tolerance and any explicit §9.4 grace. For a badge, the limit is its permitted cache age,
including any outage allowance (§9.2). Repeated presentation, connection reuse and TLS
resumption MUST NOT restart those windows. Verifiers MUST document finite limits for both
forms of evidence. They MUST stop authenticating with an expired leaf even when the evidence
remains within its acceptance window. An application session created with either method
must renew the evidence by that deadline or stop treating the session as ANS-authenticated.

The management proof that established domain control has a separate lifetime. Its expiry
does not withdraw an existing binding, shorten the status token or require a runtime
challenge. Recovery from `EXPIRED` requires fresh evidence of an eligible registration.
Historical receipts continue to verify after either recovery or revocation.

### 11.2 Receipts prove history, not liveness

A receipt for a revoked agent verifies forever — the tree is append-only. Receipt verification
without a paired liveness check (status token or badge) authenticates a corpse. §3.1's
three-proof framing exists to make this failure impossible to reach in a conformant
implementation.

### 11.3 Leaf trust versus tree-head trust

Verifying a receipt establishes that *the TL* signed the leaf — trust in the TL's key, not in an
externally-anchored tree. The inclusion path itself rides the unprotected header and is
unauthenticated (§4.3): the walk yields a computed root, and a TL willing to lie can mint a
receipt for a leaf it never published. Verifiers needing stronger assurance compare the computed
root against the TL's signed checkpoint and consistency history
([ANS-4 §5.2](ans-4-transparency.md#52-receipts-status-tokens-checkpoints)) and, where deployed,
the checkpoint's HCS anchoring
([ANS-4 §7](ans-4-transparency.md#7-checkpoint-anchoring-to-hedera-hcs)) — turning
leaf-signature trust into anchored-tree trust. Deployment postures that require anchoring are
defined there, not here.

### 11.4 DNS spoofing (badge tier)

Without DNSSEC the `_ans-badge` lookup is spoofable. The trusted-TL allowlist (§4.2) caps the
damage — an attacker can point the verifier at a *trusted* TL's badge for a different agent, but
the comparisons then fail: on the caller-verification path the expected registration and the actual
TLS client leaf both have to match (§6.2), and on the callee path `agent.host` anchors to the name the caller
dialed (§5.1 step 4), which the attacker's badge cannot rename. What the attacker cannot do is
redirect to a forging TL. The SCITT tier removes the DNS dependency from the request path
entirely.

### 11.5 `htu` authority spoofing and path rewriting

§7.7 is a deployment requirement, not advice: with the comparison URL derived from the client's
`Host` header, cross-origin proof replay is trivial. Path-rewriting hops between the caller and
the verifying process break `htu` by design; terminate Method-B verification at a hop that sees
the externally-visible path, or configure the reconstruction to reproduce it.

### 11.6 Replay-cache exhaustion

The replay cache is a bounded shared resource that fails closed. Committing the `jti` only after
the status-token binding (§7.6) keeps unauthenticated floods from consuming it — an attacker
without a TL-vouched certificate cannot occupy a single slot. Operators still monitor occupancy:
a legitimate-traffic spike that saturates the cache rejects legitimate callers.

### 11.7 Stolen access tokens

`ath` alone does not sender-constrain a token: the thief holds the token bytes and mints a
matching `ath` under its own key. The `cnf.jkt` thumbprint comparison (§7.8) is the check that
defeats token theft, and it lives with whoever validates the token. Deployments composing OAuth
on Method B MUST implement it there.

### 11.8 Hostile callee (Method B)

A caller induced to speak to the wrong endpoint leaks public artifacts and one spent,
target-bound proof (§7.10) — the exposure is bounded, but the misdirected request itself may
carry a sensitive body. Callee authentication (§5) runs *before* the request body is sent for
exactly this reason.

### 11.9 Header and JOSE smuggling

Duplicate security headers let two hops act on different bytes of the same request; §4.6 rejects
them. Open-ended JOSE headers let a proof carry instructions that a second verifier interprets
differently (`kid` steering key selection, `crit` demanding extensions, a multi-entry `x5c`
inviting a chain walk). Section 7.2 requires the verifier to reject each of these forms.
The strictness is deliberately confined to the header — the payload stays open, and §7.12 is the
evolution path, so closing the header does not close the profile.

### 11.10 Root-key trust is fetch-channel trust

A new root key is trusted on no more evidence than a TLS fetch from a trusted TL domain (§4.5),
and cached keys are never removed. A compromised `/root-keys` endpoint can therefore introduce a
key that verifiers trust until operators intervene. The append-only contract keeps the damage
auditable — keys cannot be silently swapped, only added — the collision rule blocks `kid` reuse,
and the refresh cooldown bounds the fetch-amplification surface. Deployments needing more SHOULD
pin keys explicitly and treat any addition as an operator-approval event rather than an automatic
merge.

Retirement is the unsolved half: `/root-keys` lines are never removed (§4.5), and ANS-6 defines
no in-band way to stop trusting a compromised TL key. This gap predates this layer — it is the
TL's key-management surface — and the constraint runs deeper than distribution: one key signs
every artifact, so distrusting it invalidates every receipt and status token it ever signed, and
receipts are not re-issued. Any retirement mechanism is therefore a log-wide incident procedure,
not a routine rotation, and belongs in ANS-4 alongside its producer-key compromise section. Until
one exists, the operational controls are HSM-backed TL signing keys — bounding the compromise
class to key misuse rather than key exfiltration — and the explicit pinning above.

### 11.11 Content manipulation behind the TLS terminator

Method B's operating premise cuts both ways: the hop that lets headers survive TLS termination
also sees — and can rewrite — the request body, and doing so on a *first* request trips no
replay defense (§7.10). The required §7.13 claim closes this by riding the proof's signature:
unlike an [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530) header, which the offending hop can strip or
rewrite, a claim inside the signed payload is tamper-evident — removing it invalidates the
proof. Every proof binds the request's content, including the absence of content through the
empty-content digest. Adding, removing, or rewriting content causes a mismatch; a signer that
omits the claim produces a malformed proof. As with paths (§7.3) and authorities (§11.5), the
verifier checks what the caller signed. Transfer framing may change without altering content,
but intermediaries must preserve the content octets (§7.13).

### 11.12 Post-quantum scope of revision 3

ML-DSA-44 protects the caller's per-request signature. A recorded proof expires under §7.4
and remains subject to single-use replay protection. The risk from a compromised or forgeable
P-256 request key is the creation of fresh proofs while peers still authorize that key.

The status token authorizes the signing leaf. An adversary able to forge the TL's ES256
signature could issue a token for a victim registration that authorizes the adversary's own
ML-DSA-44 leaf, then sign a fresh proof with that key. Authentication also depends on the
receipt signature, the RA's trust in the issuing CA at admission, server TLS and the trust
source used to select a revision. Revision 3 alone cannot provide end-to-end post-quantum
authentication.

## Appendix A: Worked examples

Non-normative worked examples (`_ans-badge` record, receipt and status-token structures, root-key
line, a complete Method-B request/response exchange) live at
[`examples/ans-6-examples.md`](examples/ans-6-examples.md).

## 12. References

- ANS-1 [`ans-1-registration.md`](ans-1-registration.md): registration aggregate, lifecycle, rotation.
- ANS-2 [`ans-2-versioned-naming.md`](ans-2-versioned-naming.md): ANSName, Identity Certificate admission, mTLS certificate roles.
- ANS-3 [`ans-3-dns-publication.md`](ans-3-dns-publication.md): DNS discovery and the `_ans-badge` record.
- ANS-4 [`ans-4-transparency.md`](ans-4-transparency.md): TL public API, receipts, key distribution, checkpoint anchoring.
- ANS-5 [`ans-5-integrity-monitoring.md`](ans-5-integrity-monitoring.md): out-of-band verification checks and channels.
- Trust Index [`TRUST_INDEX_SPEC.md`](https://github.com/agentnameservice/trust-index-spec/blob/main/TRUST_INDEX_SPEC.md): interaction-context authentication-strength classes (Appendix C, informative mapping in §3.3).
- [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449): OAuth 2.0 Demonstrating Proof of Possession (DPoP).
- [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515): JWS (`x5c` header, compact serialization).
- [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517) / [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518): JWK and JWA (EC keys, ES256).
- [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) defines ML-DSA signatures and AKP keys for JOSE, including JWK thumbprints.
- [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881) defines ML-DSA identifiers and public key encoding for X.509.
- [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519): JWT claims and handling of unrecognized claims.
- [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638): JWK thumbprint (`cnf.jkt`).
- [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162): Merkle tree hashing and inclusion proofs.
- [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052): COSE (receipt and status-token envelopes).
- [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785): JCS canonicalization (leaf bytes).
- [RFC 6698](https://www.rfc-editor.org/rfc/rfc6698): DANE TLSA.
- [RFC 6125](https://www.rfc-editor.org/rfc/rfc6125): TLS server-identity (hostname) verification (§5).
- [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530): HTTP content digests (digest semantics for §7.13; header form is diagnostic-only).
- [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110): HTTP semantics (header fields, auth schemes).
- [C2SP signed-note](https://c2sp.org/signed-note): root-key line format.
- [draft-ietf-wimse-s2s-protocol](https://datatracker.ietf.org/doc/draft-ietf-wimse-s2s-protocol/): WIMSE workload-to-workload authentication (informative; Method B is the RFC 9449-stable form of this pattern).
