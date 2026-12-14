# ANS-4: Transparency & Receipts

Spec: ANS-4 (Transparency & Receipts)
Audience: implementers building or operating an ANS Transparency Log (TL), and AHPs and verifiers consuming SCITT receipts

## 1. Scope

ANS-4 specifies how registration **and identity** events flow into an append-only cryptographic
log that produces verifiable receipts. ANS-4 is part of the ANS notary layer, which records what
can be cryptographically verified without making judgments about trust. Trust scoring is out of
scope for ANS and lives in the separate Trust Index specification. There is one Merkle tree; agent and
Verified-Identity events share it, read through per-object indexes (§5.3).

ANS-4 specifies:

- The inner-event JCS canonicalization, the sealed envelope, and the leaf-hash rule.
- The `TransparencyLog` contract: append with producer-signature verification, per-object reads, checkpointing.
- The TL's public verification API surface, including the C2SP checkpoint and tile endpoints.
- Producer authentication (RA → TL).
- Receipt distribution: live retrieval.
- Optional checkpoint anchoring to the Hedera Consensus Service per HCS-14 and HCS-27 (§7).

Every agent registration requires a TL seal before activation
([ANS-1 §4.3](ans-1-registration.md#43-step-3--verify-dns-activation)).

ANS-4 does **not** specify:

- The wire format an RA submits over (HTTPS POST is recommended; the spec is transport-agnostic on this point).
- How verifiers score the freshness of a receipt. Receipt-staleness scoring is out of scope here.

## 2. Terminology

- **SCITT statement**: the unit the TL accepts and seals — the JCS-canonical inner-event payload plus a producer signature. Aligned to [`draft-ietf-scitt-architecture`](https://datatracker.ietf.org/doc/draft-ietf-scitt-architecture/).
- **Sealed envelope**: the record the TL appends — `{payload: {logId, producer: {event, keyId, signature}}, schemaVersion, signature, status}`, where the outer `signature` is the TL's own attestation. The leaf hash covers the fully signed envelope (§3).
- **SCITT receipt**: the TL's signed statement that it sealed one envelope, returned as a binary COSE_Sign1 that also carries an inclusion proof (§5.2). The signature authenticates the statement; the inclusion proof supports an optional publication check against a checkpoint.
- **Producer key**: the signing key an RA instance uses to sign events submitted to the TL. Distinct from the TL's own signing key (which signs checkpoints, receipts, attestations, and status tokens).
- **Checkpoint**: a C2SP signed note recording the log's size and root hash at a point in time. Produced as batches seal; consumed by consistency-proof verifiers.

## 3. Cryptographic standards

| Requirement | Standard | Rule |
| --- | --- | --- |
| Canonicalization | [JCS (RFC 8785)](https://www.rfc-editor.org/rfc/rfc8785) | All JSON payloads MUST be canonicalized before signing or hashing. Without deterministic serialization, two implementations hashing the same logical object produce different results |
| Signature format | [JWS Detached (RFC 7515 Appendix F)](https://www.rfc-editor.org/rfc/rfc7515) | Payload is not embedded. Signatures are stored in separate fields from the data they sign |
| Co-located signatures | JWS Detached | When a signature resides in the same JSON object as its data, the signature fields MUST be excluded from the signed payload. The exclusion scope MUST be explicit |
| Signature wire format | JWS Compact | `<protected_header>..<signature>` (two dots; empty middle section is the detached payload) |
| Algorithms | ES256 (ECDSA P-256/SHA-256) | Every TL-produced signature — checkpoint, attestation, receipt, status token — and every producer key is ES256. The JWS layer additionally recognizes RS256 for interoperability (verified if presented, never emitted) and EdDSA on the ANS-0 identity-proof surface |
| Leaf hash | [RFC 6962 §2.1](https://www.rfc-editor.org/rfc/rfc6962) | `SHA-256(0x00 ‖ JCS(envelope))` over the **fully signed envelope** — including the TL's outer attestation signature. This is the leaf Tessera appends and the hash an offline verifier recomputes when walking an inclusion proof |

Every JWS protected header requires `alg` and `kid`. A producer signature also requires
`raid`, the runtime identifier of the signing RA instance (§6). The `typ` and `timestamp`
(Unix seconds at signing) headers are optional.

**TL signing-key topology.** One ECDSA P-256 key drives every outbound TL signature: the C2SP
checkpoint's primary signature line, the JWS additional-signer line on the same checkpoint, the
outer envelope attestation on every appended event, SCITT COSE receipts, and status tokens.
The reference deployment runs a single key, so its `GET /root-keys` serves one verification line
(§5.1) and verifiers map the 4-byte `kid` in a receipt's protected header to it in O(1).
Single-key is a deployment simplification, not the contract: the C2SP note format carries any
number of verifier lines, the line set is append-only (§5.1), and consumers MUST accept multiple
lines ([ANS-6 §4.5](ans-6-agent-authentication.md#45-root-keys)).

## 4. The `TransparencyLog` interface

The `TransparencyLog` contract is the protocol surface for ANS-4: append, per-object reads, and checkpointing.

`append` is the write operation. The RA POSTs the raw inner event (up to 256 KiB) with its
detached JWS in the `X-Signature` header. After verifying the producer signature (§6), the TL
MUST check for an already-sealed event by content hash before applying the admission rules for
new events. An exact retry on the original ingest route returns `200` with the original append
result, even when the sealed event lacks fields required for a new leaf.

For a new event, the TL checks the admission rules for its route, wraps the accepted event in
a sealed envelope and assigns it the next available log position. It signs a checkpoint covering
the new root as each batch seals. The append response is `200` with the assigned `logId`.
Receipts are available from the per-object receipt endpoints.

The badge serves a sealed event with its inclusion proof and computed status. The audit history
includes every event on the object's stream with its proof. The TL also serves a COSE receipt
and, for agents, a status token (§5.2).

Bulk reads are the checkpoint endpoints plus the static C2SP tile surface (§5.2): consumers that want the whole log walk the tiles; there is no separate paginated range API.

### 4.1 Agent event formats

The V2 registration management API can publish V3 agent events. In the TL HTTP API a producer
submits a V3 event to `POST /v3/internal/agents/event`. The log labels the sealed envelope
`schemaVersion: "V3"`. Its `payload` conforms to the [V3 agent schema](../api/tl-response-schema-v3.json).
The same public badge and audit URLs can return entries of different versions. Readers MUST select
the format of each entry before interpreting its fields. A reader that cannot interpret the format
MUST NOT use the entry to authorize a peer.

For V1 entries, DNS records are keyed by name and each certificate role has a single
certificate field with an optional rotation list. V2 uses arrays for DNS records and for
each certificate role. Historical entries can omit fields required at activation today.
A TL serves these entries as signed, and an exact retry returns the original entry.

The V3 schema describes what a signed entry can carry. ANS-1 and ANS-2 determine which names
and credentials a Registration Authority may admit. The TL MUST check that the event's
`ansName` agrees with its host and registration version, when present, and that later events
preserve the registration's ID, host and assigned name. Within one TL, an agent ID on a
badge or status token MUST identify a single registration. A later event for that
registration may come from a different enrolled instance (§6), including its first V3 event.

The RA applies the [name assignment rules in ANS-2 §2.3](ans-2-versioned-naming.md#23-coexistence).
It may assign a previously activated versionless name to a new ID only after the log seals
`AGENT_REVOKED` for the registration that held it. The earlier entries remain readable
under the earlier ID.

Each V3 agent event other than revocation carries the complete current attestation and
expiry. For a new `AGENT_RENEWED`, the TL MUST require `renewalStatus: SUCCESS` before
accepting the snapshot as current (§5.2). When a V3 snapshot carries forward an existing
certificate, it preserves the recorded type, including `X509-DV-CLIENT` for a legacy
Identity Certificate. A certificate change preserves the registration's deprecation.

An `AGENT_UPDATED` event MUST carry the complete profile and endpoint collection required by
[ANS-1 §6.5](ans-1-registration.md#65-agent_updated-and-endpoint-snapshots). The TL MUST check
that the registration is active in the sealed lifecycle and that its certificate bindings,
including admission facts, and `expiresAt` match the preceding eligible snapshot. Compare the
equivalent fields when moving from V1 or V2. Evaluate expiry at read time, including when
publication occurred after a certificate lapsed. A revoked registration cannot accept an update.

A V3 event sealed before endpoint adoption can lack `endpointMetadata`.
Treat that evidence under its original rules. Once a snapshot includes the collection, the TL
MUST reject subsequent non-revocation events that omit it. Only an `AGENT_UPDATED` event
may change the published profile or endpoint collection. The TL MUST reject duplicate location
tuples and inconsistent service attributes under ANS-1 §7.4. An absent collection never clears
previously published endpoints.

A retirement-only renewal may omit `domainValidation` when the original method was never
recorded. Before sealing it, the TL MUST compare it with the preceding eligible certificate
snapshot for the same registration. At least one binding must be removed. Every remaining
leaf must already be authorized in the same role and retain its recorded certificate facts.
The new snapshot omits any TLSA records from the earlier evidence, as required by
[ANS-3 §3](ans-3-dns-publication.md#3-record-set-and-child-label-structure). It must preserve
all other attestations and calculate `expiresAt` under [ANS-1 §7.3](ans-1-registration.md#73-expiry).
If the published history cannot establish those conditions or already records a validation
method, the TL MUST reject the omission.
An addition or replacement requires a recorded method even when the number of leaves falls.

**Moving a registration to V3.** After adopting V3, an RA MUST sign every new agent
lifecycle event in V3. This includes activation of a registration already pending at
adoption. An existing registration moves to V3 when its next new event seals. Reading
its badge, issuing a status token or repeating a completed operation creates no event.

The RA builds the snapshot from its records, the signed history and evidence established
by the operation. For operations requiring domain proof, the RA can reuse only a proof that
qualifies under [ANS-1 §4.2.1](ans-1-registration.md#421-reusing-domain-proof).
A retirement alone can proceed under the rule above.
If required evidence is unavailable, the RA MUST identify what is missing and leave the
change uncommitted. Current evidence remains subject to its usual expiry and status rules.
Revocation requires neither a certificate snapshot nor a new domain challenge.

**Adopting endpoint snapshots.** Deploy TL and discovery support before enabling updates.
Use authoritative owner data to recover the association between each service and its metadata.
Where a legacy association is ambiguous or exceeds the new limits, require the owner to replace
it before publishing the first endpoint snapshot. Until then, the registration remains usable
under the preceding rules, including credential retirement and revocation. A credential change
alone does not require migration to the endpoint collection.

The RA delivers events signed before adoption on their original routes with their original
bytes and signatures. It resolves pending submissions in order before publishing a later
change, except that terminal revocation supersedes unsealed renewals and updates. If an acknowledgement
is lost, the RA retries the original submission. If the TL confirms rejection without
sealing and the change still applies, the RA signs the corrected event in V3.

Once the first V3 event seals for a registration, the TL MUST reject any new V1 or V2 leaf
for that registration. An exact retry of a sealed event still returns its original result
(§4). Earlier entries, signatures and receipts remain verifiable in their original form.

## 5. Public verification API

A conforming TL MUST expose the following REST API surface (HTTPS; JSON unless noted):

| Endpoint | Purpose |
| --- | --- |
| `GET /v1/agents/{agentId}` | Badge: sealed event, TL attestation, inclusion proof, and computed status for one agent |
| `GET /v1/agents/{agentId}/audit` | Paginated history of the agent's events, each with its own proof |
| `GET /v1/agents/{agentId}/receipt` | SCITT COSE receipt for the agent's leaf (binary COSE) |
| `GET /v1/agents/{agentId}/status-token` | Short-lived signed status token (`application/ans-status-token+cbor`, §5.2) |
| `GET /v1/log/checkpoint` | Latest signed checkpoint (JSON view) |
| `GET /v1/log/checkpoint/history` | Checkpoint history with pagination, for consistency-proof verification |
| `GET /v1/log/schema/{version}` | JSON Schema definition for a given event schema version |
| `GET /root-keys` | The TL verification line (§5.1, text/plain) |
| `GET /checkpoint` | The raw C2SP signed checkpoint note (static tile surface) |
| `GET /tile/*` | C2SP tlog-tiles: Merkle tree tiles and entry bundles for bulk verification |

Read-only endpoints require no authentication. Verification MUST NOT require access to producer public keys or knowledge of RA implementation details: every proof verifies against the TL's own published key.

### 5.1 Key distribution

The TL distributes its verification keys via `GET /root-keys` as newline-delimited sumdb-note
verifier lines (text/plain), so any verifier can check checkpoint, receipt, attestation, and
status-token signatures without contacting the RA. The reference deployment publishes one line —
its single-key topology (§3) — but the format and this contract are multi-line; the 4-byte key
hash embedded in each line is the value receipts carry as the COSE `kid`.

The line set is **append-only**. A TL MAY add a key (a new line); it MUST retain every previously
published line. Keys never expire — a retired key stops signing new artifacts, but removing its
line would strand every receipt, attestation, and status token it ever signed. Verifiers cache
and merge accordingly
([ANS-6 §4.5](ans-6-agent-authentication.md#45-root-keys)).

### 5.2 Receipts, status tokens, checkpoints

**COSE receipt profile.** A receipt is a COSE_Sign1 (RFC 9052): protected header `{alg: ES256,
kid: <4-byte SPKI key hash>, vds: 1 (RFC 9162 SHA-256), CWT claims: {iss, iat}}`; unprotected
header `{396 (verifiable-data-structure proofs): {-1: treeSize, -2: leafIndex, -3: inclusion
path, -4: rootHash}}`; payload: the sealed envelope. The signature covers the protected header
and the payload only; nothing in the unprotected header, `rootHash` included, is signed.

**What a receipt proves.** A receipt whose signature verifies under a `/root-keys` key is the TL's
authenticated statement that it sealed that envelope. For a relying party acting on the TL's
assertions about an agent, that signature is the check; the inclusion proof adds nothing to it,
and an altered proof cannot change what the TL asserted.

The inclusion proof serves a separate, optional purpose. Recomputing the leaf hash (§3) and
walking the path yields the root of a tree of `treeSize` leaves; a verifier that compares it with
the root of the TL's checkpoint for the same `treeSize` confirms that the TL published a tree head
containing the leaf. That is the publication check auditors and monitors use for tree-head
attestation. It is not part of authenticating the statement, and because the same TL signs both
the receipt and the checkpoint it does not establish the log's honesty; consistency between
checkpoints (§9.1), HCS anchoring (§7), and ANS-5 monitoring do that. The `rootHash` in the
unprotected header is a convenience copy and MUST NOT be treated as verified.

**Receipt tree size.** A receipt is issued against a checkpoint that covers its leaf, and a TL
MAY store it and return it unchanged as the tree grows, so a receipt's `treeSize` is normally
below the size in the current `/checkpoint`. That is not staleness, and verifiers MUST NOT treat
it as an invalid receipt, identity, or signature. A verifier performing the publication check on
such a receipt uses the checkpoint the TL signed at that size, served with its signature lines by
`GET /v1/log/checkpoint/history` (`fromSize` and `toSize` equal to `treeSize`), or an RFC 6962
§2.1.2 consistency proof from `treeSize` to the current checkpoint built from the `/tile/*`
surface.

**Status tokens.** `GET /v1/agents/{agentId}/status-token` returns a short-lived signed
assertion of the agent's computed status (`application/ans-status-token+cbor`; default TTL one
hour), signed by the same TL key. Verifiers that need a fresh liveness signal without walking
proofs consume this; verifiers MUST check the token's expiry themselves.

**Renewal snapshots.** The TL MUST accept a new `AGENT_RENEWED` only if it carries
`renewalStatus: SUCCESS` and the complete certificate snapshot required by
[ANS-1 §6.3](ans-1-registration.md#63-agent_renewed). The RA attests to the certificates in its
committed state. The TL checks the event format and the certificate groups required by the
registration. Once sealed, the snapshot replaces the preceding certificate evidence in full.

For an already-sealed renewal, `SUCCESS` and a complete snapshot establish eligibility.
If a historical V1 or V2 renewal omits `renewalStatus`, the TL MAY use a complete snapshot only when it can establish
that the authenticated producer issued `AGENT_RENEWED` only on successful completion at the
time. Incomplete snapshots and renewals marked `PENDING` or `FAILED` are ineligible.
A complete, sealed `AGENT_UPDATED` also supplies current evidence. Derive metadata commitments and
both certificate lists from the same eligible snapshot. Later renewals carry the current endpoints
forward, including any removals.
The badge MUST skip ineligible renewals and serve the preceding eligible envelope with its own
inclusion proof, subject to expiry and any later deprecation or revocation. If no eligible
snapshot exists, the TL MUST NOT serve current certificate evidence or issue a status token.
The audit history preserves every original envelope, including skipped renewals. Its inclusion
proof identifies the original leaf once a checkpoint covers it.

In a V3 snapshot, an imported Identity Certificate has type `X509-EXTERNAL`.
Its `issuerRevocationStatus` records the issuer information available at admission
(`good` or `unknown`). A known revoked leaf fails admission. For a newly admitted
Identity Certificate, `sharedKey` records whether another registration at this RA
already authorized the same public key for that account at admission. These fields describe
that admission decision. Subsequent changes to other registrations do not alter it.
Older bindings carried forward retain their recorded facts. The token carries the
fingerprint and type in the role-specific array defined by ANS-6.

After `AGENT_REVOKED` seals, the TL MUST report `REVOKED`. For an active or deprecated
registration with a server binding, it MUST report `EXPIRED` once the read time is later than the selected snapshot's
`expiresAt` ([ANS-1 §7.3](ans-1-registration.md#73-expiry)). Through that instant, a deprecated
registration reports `DEPRECATED`. An active registration reports `WARNING` within the warning
window and `ACTIVE` before it. A deprecation event without a certificate snapshot leaves the
preceding eligible snapshot in effect. As soon as a V3 snapshot with an empty `serverCerts`
array seals, the TL MUST report `EXPIRED` for an unrevoked registration. An empty identity
set authorizes no caller certificate.

When issuing a status token, the TL MUST take both certificate lists from the same snapshot as
the badge. Use the V2 or V3 arrays, or the V1 `valid*Certs` arrays (falling back to the corresponding
singleton for a historical V1 event without that array). Include all still-valid overlap
fingerprints and exclude expired entries using their attested `notAfter` where available.
The badge retains those dates in its signed payload. The token's `exp` MUST be no later than
the earliest of `iat` plus the configured token lifetime, the snapshot's `expiresAt`, and any
included certificate's known `notAfter`.

The status-token endpoint MUST return HTTP 410 with `Cache-Control: no-store` for
`EXPIRED` or `REVOKED`. A sealed replacement that restores every required certificate
group on an unrevoked registration can restore token issuance. Revocation is permanent.
The owner's domain-proof reuse deadline has no effect on public status or token lifetime.

**Checkpoints and tiles.** The raw checkpoint at `GET /checkpoint` is a C2SP signed note. Its
primary signature line carries `<4-byte keyhash> ‖ <ASN.1 DER ECDSA signature over SHA-256(note
body)>`, base64-encoded per the note format; a standard-JWS additional-signer line is appended to
the same note by the same key. The `GET /tile/*` surface serves the Merkle tree in C2SP
tlog-tiles form for bulk and offline verification. A checkpoint that verifies under a
`/root-keys` key proves that the TL signed that tree head; that the head extends earlier heads is
established by a consistency proof computed from the tiles (§9.1).

### 5.3 Identity surface

This surface is present only when the RA implements the **optional** Verified Identity capability
([ANS-0 §12.2](ans-0-identity-anchor.md#122-optional-capability-verified-identities)). A TL
serving an RA without it exposes none of the `/v1/identities/*` routes and seals no `IDENTITY_*`
events, and is fully conformant.

There is **one transparency log — a single Merkle tree.** Every event, agent or identity, is
producer-signed and appended to that one tree in log order. A **"stream"** is a **read index**
over that single log (by `agentId` or `identityId`), never a separate tree. The Verified-Identity
object ([ANS-0 §4](ans-0-identity-anchor.md#4-the-verified-identity-object)) is sealed and read
through this surface; ANS-0 defines the object and the visibility semantics, ANS-4 the routes.

The identity **event family** is `IDENTITY_VERIFIED`, `IDENTITY_UPDATED`, `IDENTITY_REVOKED`,
`IDENTITY_LINKED`, `IDENTITY_UNLINKED` ([ANS-0 §8.1](ans-0-identity-anchor.md#81-the-identity-event-family-and-ingest)).
The sealed-payload field set and per-type required-field matrix are documented there; the
machine-readable conformance schema is [`api/identity-event-schema-v2.json`](../api/identity-event-schema-v2.json),
which a sealed identity log entry MUST validate against. Proof, rotation, and revocation events
are indexed under `identityId`; link/unlink events are additionally indexed under each named
`ansId` for the read-time join. The TL public read surface gains:

| Endpoint | Purpose |
| --- | --- |
| `GET /v1/identities/{identityId}` | Latest sealed event + proof + computed `{status, keys[], keysLogId}` for one identity |
| `GET /v1/identities/{identityId}/audit` | Paginated history of the identity's event chain, each with its own proof |
| `GET /v1/identities/{identityId}/receipt` | SCITT COSE receipt for the identity leaf |
| `GET /v1/identities/{identityId}/agents` | Reverse join — currently-linked agents (paginated) |
| `GET /v1/agents/{agentId}/identities` | The computed who-identities list for one agent (paginated) |
| `GET /v1/agents/{agentId}/identities/history` | Link/unlink events naming this agent (audit envelope) |

The agent badge (`GET /v1/agents/{agentId}`) additionally carries a computed `identities[]` array
joining the agent's live who-identities, governed by the visibility predicate and read-side
revocation terminality of [ANS-0 §8.2–§8.3](ans-0-identity-anchor.md#82-computed-reads-and-the-visibility-predicate):
a link is visible when the link's latest event is `LINKED` **and** the agent is live; a `REVOKED`
identity stays listed with `keys[]` omitted; when the join cannot be computed the array is omitted
and `identitiesUnavailable: true` is set. These reads require no authentication (the verifier's
offline-evidence hop); only the ingest lane (§6) requires the producer credential.

## 6. Producer authentication

Each time an RA instance starts, it MUST use a unique `raId` for that run. The instance
uses that ID across the registrations it handles. One RA may operate several instances
at once. The instance authenticates to the TL using the log operator's chosen method
and enrolls its `raId` and public signing key. Rotating the signing key changes the `kid`
while the running instance keeps its `raId`.

Every submission carries a detached JWS in `X-Signature`. The TL MUST verify the signature
using the enrolled key for the protected `(raid, kid)` pair and reject an unknown,
expired or revoked key. When the event carries a `raId`, it MUST match the protected
`raid`. The TL then applies the event and lifecycle rules in §4. The operator may impose
additional restrictions on submissions.

The TL's producer-key API accepts the instance identifier, chosen key ID, ES256 public key
and validity window at `POST /internal/v1/producer-keys`. The private key stays with the RA.
The TL returns the registered key's ID, status and fingerprint. A duplicate key ID returns
`409`. An operator can also provision the enrollment for the instance.

Rotation uses an overlap window: new keys are registered with future `valid_from` dates; both old and new
remain active during the transition. Expiry and revocation both gate **new** ingest — an expired or revoked
key can no longer sign events the TL will accept. Already-sealed events are unaffected: the log is
append-only, and verifiers check the TL's own attestations, receipts, and checkpoints against `/root-keys`,
never producer keys.

All agent event formats use the same producer authentication. The agent routes are
`/v1/internal/agents/event`, `/v2/internal/agents/event`, and `/v3/internal/agents/event`.
Verified Identity events use `/v1/internal/identities/event` and retain their V2 format. The TL rejects a cross-lane body — an `IDENTITY_*` payload on an
agent route, or an `AGENT_*` payload on the identity route — with `422 INVALID_EVENT`, so the two
object types never interleave at ingest.

## 7. Checkpoint anchoring to Hedera (HCS)

The TL's checkpoints MAY additionally be published to the [Hedera Consensus Service](https://hedera.com/consensus-service),
anchoring the log's state roots in a public, append-only consensus history that neither the TL
operator nor any single network node can rewrite. Two finalized Hashgraph Online standards define
the shape:

- **[HCS-27 (Merkle Tree Profile and Proofs)](https://hol.org/docs/standards/hcs-27/merkle-profile/)**
  defines the checkpoint commitment: the TL publishes periodic Merkle root checkpoints (root hash
  and tree size) to a designated HCS topic as typed consensus messages. The HCS-27 "Merkle v1"
  tree profile is the RFC 9162 §2 Merkle Tree Hash — SHA-256 with the `0x00` leaf prefix and
  `0x01` node prefix — which is exactly the tree this TL already builds (§3), so an on-ledger
  root verifies directly against the log's tiles with no profile translation.
- **[HCS-14 (Universal Agent ID)](https://hol.org/docs/standards/hcs-14/)** defines the portable
  agent identifier (`uaid:` scheme) used when referencing ANS-registered agents across networks;
  its ANS resolution profile maps UAIDs onto the DNS- and web-published ANS surface.

Only cryptographic commitments go on-ledger: log entries, metadata, and proof bundles remain
off-ledger with the TL. A verifier checks an anchored checkpoint by fetching the topic message
from at least two independent HCS mirror nodes, comparing it against the TL's published
checkpoint byte-for-byte, and validating the TL signature via `/root-keys` (§5.1). The operator
publishes the HCS topic ID alongside its TL origin documentation; pinning the topic ID to the
TL's identity is the defense against topic substitution.

**Status.** The HCS-14 and HCS-27 standards are finalized. The open-source reference
implementation does not yet ship the HCS publishing adapter; it slots in at the checkpoint
boundary without changing the wire contract of any surface above.

## 8. Conformance

A conformant ANS-4 implementation:

1. Accepts statements only with verified producer signatures (§6) and seals each into a leaf per the leaf-hash rule (§3).
2. Dedupes appends by content hash, so byte-identical retries land on the same leaf.
3. Returns SCITT receipts matching the COSE profile in §5.2, each issued against a checkpoint that covers its leaf.
4. Exposes the verification API (§5) over HTTPS with no authentication on read-only endpoints.
5. Implements producer authentication with overlap-window key rotation (§6).
6. Distributes its verification key via `/root-keys`, retaining every previously published line (§5.1).
7. Honors JCS canonicalization, JWS Detached signatures, and the protected-header rules of §3.

**Operator policy** (rotation cadence, checkpoint batching window, status-token TTL, HCS anchoring cadence) is deployment choice; a conforming verifier MUST NOT reject a receipt because an operator's cadence differs from another deployment's.

## 9. Security considerations

### 9.1 RA / TL collusion

When the RA and TL are operated by the same entity, that entity could in principle forge events with no
independent check, because the keys that sign producer signatures and TL checkpoints are under the same
operator's control. The public checkpoint and tile surface is the mitigation the log itself provides:
checkpoints are signed, history is retained, and any third party can fetch tiles and verify consistency
between checkpoints — a rewritten log cannot produce consistent proofs against previously published
checkpoints. Anchoring checkpoints to the Hedera Consensus Service (§7) strengthens this further: the
on-ledger consensus history is outside the operator's control entirely. A federated deployment runs the RA
and TL under different operators, eliminating collusion as a single-entity risk.

### 9.2 Producer-key compromise

A compromised producer key allows an attacker to submit forged events to the TL. The TL accepts them because
the signature validates. The overlap-window rotation rule (§6) lets the operator revoke the compromised key
without disturbing the log: revocation stops new ingest under that key, previously-sealed events remain
verifiable through the TL's own signatures, and the sealed history bounds what the attacker could have
injected to the compromise window.

### 9.3 Sealed event types

The TL records the agent event family — `AGENT_REGISTERED`, `AGENT_RENEWED` (both Server Certificate
renewal and Identity Certificate rotation), `AGENT_UPDATED`, `AGENT_DEPRECATED`, `AGENT_REVOKED` — and the
Verified-Identity event family — `IDENTITY_VERIFIED`, `IDENTITY_UPDATED`, `IDENTITY_REVOKED`,
`IDENTITY_LINKED`, `IDENTITY_UNLINKED` (defined in
[ANS-0 §8.1](ans-0-identity-anchor.md#81-the-identity-event-family-and-ingest)). ANS-4 specifies
that the TL accepts these event types, seals each with the same receipt format, and preserves
them. All of them are appended to the one Merkle tree (§5.3); the per-object "streams" are read
indexes, not separate logs.

## Appendix A: Worked examples

Non-normative worked examples (sealed envelope, TL badge response, revocation event, producer key registration) live at [`examples/ans-4-examples.md`](examples/ans-4-examples.md).

## 10. References

- ANS-0 specification: [`ans-0-identity-anchor.md`](ans-0-identity-anchor.md). Binding rule, foundational principles.
- ANS-1 specification: [`ans-1-registration.md`](ans-1-registration.md). Event set, registration aggregate, lifecycle.
- ANS-3 specification: [`ans-3-dns-publication.md`](ans-3-dns-publication.md). `_ans-badge` record carrying the TL endpoint pointer.
- ANS-5 specification: [`ans-5-integrity-monitoring.md`](ans-5-integrity-monitoring.md). Integrity Monitor operating principles, verification procedure consuming TL receipts.
- [draft-ietf-scitt-architecture](https://datatracker.ietf.org/doc/draft-ietf-scitt-architecture/): SCITT Transparency Service.
- [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785): JCS canonicalization.
- [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515): JWS.
- [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052): COSE (binary receipt envelope).
- [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962): Merkle tree leaf hashing (§3).
- [HCS-14](https://hol.org/docs/standards/hcs-14/): Universal Agent ID (§7).
- [HCS-27](https://hol.org/docs/standards/hcs-27/merkle-profile/): Merkle Tree Profile and Proofs — HCS checkpoint anchoring (§7).
- [C2SP tlog-checkpoint / tlog-tiles](https://c2sp.org/): checkpoint note and tile formats (§5.2).
