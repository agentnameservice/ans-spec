# ANS-1: Registration & Lifecycle

Spec: ANS-1 (Registration & Lifecycle)
Audience: implementers building an ANS-conformant Registration Authority (RA)

## 1. Scope

ANS-1 defines how an agent's **primary anchor** — an FQDN proven through ANS-0's [fqdn profile](identity-profiles/fqdn.md) — binds to operational metadata (display name, description, endpoints) and how that binding moves through a lifecycle. ANS-1 specifies:

- The `RegistrationService` contract: register, verify-acme, verify-dns, revoke, plus the server-certificate renewal and identity-certificate rotation operations.
- The registration aggregate's data shape and identifier set.
- The lifecycle state machine (§4.4).
- The event set the RA emits to the Transparency Log (ANS-4).

ANS-1 reads the agent's primary anchor through the ANS-0 proof-of-control gate
([ANS-0 §3](ans-0-identity-anchor.md#3-the-proof-of-control-gate)) and does not re-implement
per-kind mechanics. The agent (the *what*) carries one FQDN primary anchor; operator identities
(the *who*) are **Verified Identities** proven and linked per ANS-0
([§4](ans-0-identity-anchor.md#4-the-verified-identity-object),
[§6](ans-0-identity-anchor.md#6-identity-links)), not registration anchor types.

ANS-1 does **not** specify the proof-of-control gate itself (ANS-0), the ANSName form or Identity Certificate binding (ANS-2), DNS emission (ANS-3), TL sealing (ANS-4), continuous verification (ANS-5), or trust scoring (the separate Trust Index specification).

## 2. Terminology

- **Registration**: an aggregate the RA owns, identified by `agentId`, carrying the ANSName (the host with an optional version prefix), operational metadata, status, and lifecycle history.
- **AHP (Agent Hosting Platform)**: the operator that hosts the agent's code and manages its DNS and certificates. Submits the registration request.
- **Lifecycle event**: an event the RA submits to the TL at activation (`AGENT_REGISTERED`), on Server Certificate renewal or Identity Certificate rotation (`AGENT_RENEWED`), or at revocation (`AGENT_REVOKED`).
- **Identity Certificate**: an optional certificate binding the registration's ANSName, issued from the RA's private CA against an operator-submitted CSR. A registration without one registers, activates, and operates on its Server Certificate alone (§7.2).

## 3. The `RegistrationService` interface

The `RegistrationService` is the protocol contract for ANS-1; conformant implementations expose `register`,
`verifyACME`, `verifyDNS`, `getRegistration`, `list`, and `revoke`, plus the server-certificate renewal family
and identity-certificate rotation. The stored `LifecycleStatus` set is `PENDING_VALIDATION`, `PENDING_DNS`,
`ACTIVE`, `DEPRECATED`, `REVOKED`, `FAILED`, and `EXPIRED`; the RA additionally surfaces `PENDING_CERTS` in
the pending-registration response as the derived phase while certificate issuance is in flight (it is not a
distinct stored state).

The `agentHost` field is the operational FQDN used in the registration's ANSName and DNS records.

## 4. Registration sequence

Registration is a three-step flow driven by the AHP: the RA accepts the request and returns the domain-control
challenges (`PENDING_VALIDATION`), verify-acme proves domain control and issues certificates (`PENDING_DNS`),
and verify-dns confirms the published records and activates the agent (`ACTIVE`). ANS never writes DNS on the
operator's behalf — every DNS step is the AHP publishing records the RA hands it.

### 4.1 Step 1 — pending registration

The AHP submits a registration request:

| Group | Field | Required | Description |
| --- | --- | --- | --- |
| **Identity** | `agentHost` | Yes | Operational FQDN (RFC 1123) |
| | `version` | No on V2 | Include a bare version such as `1.0.0` to select a versioned ANSName. The V1 registration request still requires a version. |
| | `agentDisplayName` | Yes | Human-readable name (max 64 chars) |
| | `agentDescription` | No | Brief capability description (max 150 chars) |
| **Endpoints** | per-endpoint `protocol` | Yes | `A2A`, `MCP`, or `HTTP-API` (minimum 1 endpoint) |
| | per-endpoint `agentUrl` | Yes | The endpoint URL; its hostname MUST equal `agentHost` (case-insensitive) |
| | per-endpoint `metaDataUrl` | No | Protocol metadata location |
| | per-endpoint `metaDataHash` | No | `SHA256:`-prefixed SHA-256 of the document at `metaDataUrl`, computed and declared by the AHP (format-validated by the RA, not re-fetched). Sealed into the TL `attestations.metadataHashes` map keyed by the protocol token |
| | per-endpoint `documentationUrl` | No | Developer documentation |
| | per-endpoint `functions` | No | Function declarations: `id`, `name`, optional `tags` |
| | per-endpoint `transports` | No | `STREAMABLE-HTTP`, `SSE`, `JSON-RPC`, `GRPC`, `REST`, `HTTP` |
| **Discovery** | `discoveryProfiles` | No | The DNS record families the RA emits for this registration, per [ANS-3 §6](ans-3-dns-publication.md#6-discovery-profiles). Defaults to `ANS_DNSAID` |
| **Certificates** | `identityCsrPEM` | No | CSR for the Identity Certificate. When omitted, the agent registers without one and cannot add one later (§7.2) |
| | `serverCsrPEM` | Conditional | CSR for the RA-issued Server Certificate |
| | `serverCertificatePEM` (+ optional `serverCertificateChainPEM`) | Conditional | BYOC Server Certificate. Exactly one of `serverCsrPEM` / `serverCertificatePEM` MUST be present |

Pending-stage validations:

1. `agentHost` MUST be a syntactically valid FQDN (RFC 1123).
2. Each endpoint's `agentUrl` MUST carry `agentHost` as its hostname (case-insensitive). The constraint keeps endpoint URLs reachable through the same TLS certificate that anchors the agent's identity.
3. Exactly one of `serverCsrPEM` and `serverCertificatePEM` MUST be present (CSR or BYOC, never both, never neither).
4. The endpoint set MUST contain at least one endpoint with valid `protocol` and `agentUrl`, and at most one endpoint per protocol (`DUPLICATE_PROTOCOL`, 422).
5. `agentDisplayName` and `agentDescription` length limits apply (64 and 150 chars respectively).
6. The requested name and owner MUST meet the [ANS-2 naming and coexistence rules](ans-2-versioned-naming.md#23-coexistence). A conflicting full name or ownership claim returns 409.

If valid, the RA assigns an `agentId` (UUID v4), constructs the ANSName under [ANS-2 §2](ans-2-versioned-naming.md)
and sets the registration to `PENDING_VALIDATION`. The response gives the owner a DNS-01 or
HTTP-01 challenge for the registered host. For a Server Certificate CSR, the RA may use its
issuer's challenge when the RA can bind it to this owner and host. A BYOC Server Certificate
requires no issuance order.

### 4.2 Step 2 — verify-acme (domain control and certificate issuance)

After publishing the challenge artifact, the AHP calls `verifyACME(agentId)`. The RA MUST
establish that the authenticated owner controls the registered host and record the method
that succeeded. A certificate issuer may require fresh validation for any issuance, including
a public Server Certificate requested by CSR. The RA must meet those requirements even when
it has already verified the owner's domain control for ANS.

On a passing gate the RA:

1. Finalizes the server-certificate order (or validates the BYOC certificate). Asynchronous CAs (e.g. RFC 8555 ACME CAs) may return an order-pending result; re-POSTing verify-acme re-drives the order until the certificate issues.
2. Signs the Identity CSR at the private CA — **only when one was submitted at registration**. A registration without a pending Identity CSR is not an error; the agent advances without an Identity Certificate.
3. Transitions the registration to `PENDING_DNS`. The verify-acme response is a status body (status, phase, completed/pending steps, timestamps); the AHP fetches the production DNS record set it must publish from the registration detail response while `PENDING_DNS` (content per [ANS-3 §3](ans-3-dns-publication.md)), and the issued certificates from the `GET …/certificates/*` endpoints.

Conformant implementations MUST gate identity-certificate issuance on the presence of a pending Identity CSR, not unconditionally on lifecycle entry.

#### 4.2.1 Completing domain proof for a first V3 event

For the first V3 event that requires a domain-validation method, the RA can use its records,
the signed history or a successful challenge from the requested operation. If none establishes
how the owner proved control of the host, the owner MUST complete a challenge before the RA
accepts the change. This includes Identity Certificate rotation and an activation that has
yet to be signed.

If a separate challenge is needed, the RA returns `409 DOMAIN_VALIDATION_REQUIRED` with
`details.validationUrl`. The owner starts the challenge by posting to that URL
(`…/{agentId}/domain-validation`), publishes the DNS-01 or HTTP-01 artifact and posts its
`validationId` to `…/{agentId}/verify-acme`. The RA checks the challenge for the authenticated
owner, registration, host, method and expiry. Success records the method actually used.
The owner then retries the original operation. Completing the challenge does not activate
the registration, issue a certificate or apply a queued change.

An unsuccessful challenge leaves the existing registration and certificate bindings in
place, subject to their normal expiry. A signed event is retried as originally submitted.
Revocation needs no domain-validation method and can proceed immediately
([ANS-4 §4.1](ans-4-transparency.md#41-agent-event-formats)).

### 4.3 Step 3 — verify-dns (activation)

After publishing the ANS records, the AHP calls `verifyDNS(agentId)`. The RA checks live DNS
against the records it announced under [ANS-3 §4](ans-3-dns-publication.md#4-activation-validations).
A DNSSEC-authenticated mismatch in those records blocks activation. For SVCB and HTTPS records,
the sealed event includes `dnsRecordsProvisioned[].dnssecVerified` when the resolver authenticated
the answer. An active registration can still fail a client's DANE check.

Once the records verify, an RA using ANS-4 persists the signed `AGENT_REGISTERED` event and
submits it to the TL. The RA MUST wait for the TL to acknowledge the seal before
committing `ACTIVE` and reporting success.
A retry of `verifyDNS` replays the original event bytes and signature so the TL can recognize a duplicate.

### 4.4 The state machine

```text
                ┌────────────────────┐
                │ PENDING_VALIDATION │──────────────┐
                └──────────┬─────────┘              │
                           │ domain control proven, │ lapses to EXPIRED /
                           │ certificates issued    │ cancel to REVOKED
                           ▼                        ▼
                    ┌──────────────┐         ┌───────────────────┐
                    │ PENDING_DNS  │────────▶│ EXPIRED / REVOKED │
                    └──────┬───────┘         └───────────────────┘
                           │ DNS verified and TL seal acknowledged where applicable
                           ▼
                    ┌──────────────┐         ┌──────────────┐
                    │    ACTIVE    │────────▶│  DEPRECATED  │
                    └──────┬───────┘         └──────┬───────┘
                           │ AHP or RA              │ AHP or RA
                           │ revokes                │ revokes
                           ▼                        ▼
                    ┌──────────────────────────────────────────┐
                    │                 REVOKED                  │
                    └──────────────────────────────────────────┘
```

`REVOKED`, `FAILED`, and `EXPIRED` are terminal. Revocation is idempotent. Cancelling a pending
registration transitions it to `REVOKED` and revokes any already-issued Identity Certificates at
the private CA. Cancellation MUST prevent further activation submissions and any in-flight
`verifyDNS` from committing `ACTIVE`.

If `AGENT_REGISTERED` may have reached the TL, the RA MUST durably record the cancellation and
reconcile the submission with the TL. A missing acknowledgement alone does not establish failure.
If the event seals, the RA MUST queue a signed `AGENT_REVOKED` for delivery before clearing the
cancellation record. If activation was never submitted or definitively failed without sealing,
there is no public registration to revoke. The outcome determines when the RA can release
a versionless name under [ANS-2 §2.3](ans-2-versioned-naming.md#23-coexistence).

The RA refuses an owner’s request to cancel a `PENDING_VALIDATION` registration still awaiting its domain-control
challenge (`CANNOT_CANCEL`). The expiry sweep moves it to `EXPIRED` without a TL event.

`DEPRECATED` and `FAILED` are defined states (`ACTIVE → DEPRECATED` a valid transition, `FAILED` a
pending-side terminal), but no RA operation drives either today (§6.3).

Certificate renewal and rotation on an `ACTIVE` registration emit a TL event without changing its stored lifecycle status.

## 5. Identifiers

| Identifier | Format | Assigned by | Mutable | Scope | Purpose |
| --- | --- | --- | --- | --- | --- |
| **`agentId`** | UUID v4 | RA at registration | No | Issuing RA | Registration-instance key; used in the RA API paths (`/v2/ans/agents/{agentId}`, `/v1/agents/{agentId}`) |
| **`ansId`** | UUID | RA | No | Issuing RA | The same registration ID as `agentId`, carried in each sealed agent event |
| **`logId`** | UUID v7 | TL at ingest | No | TL | The Transparency Log entry identifier, wrapped around the producer event when the TL seals it |
| **`agentHost`** | RFC 1123 FQDN | AHP submits | No | Global | Operational endpoint where the agent terminates TLS |
| **`ANSName`** | `ans://{host}` or `ans://v{ver}.{host}` | Assigned at registration | No | ANS namespace | Identifies the registration under [ANS-2 §2](ans-2-versioned-naming.md#2-the-ansname) |
| **`ownerId`** | RA-defined | RA from its authentication system | No | Issuing RA | The authenticated principal that owns the registration; scopes reads and lifecycle operations |

The TL wire envelopes carry an optional `providerId` field on agent events, but the agent lane leaves it empty; `providerId` is populated on identity-lane events only ([ANS-0 §4](ans-0-identity-anchor.md#4-the-verified-identity-object)). An FQDN can lead to registrations at different RAs. An ownership or RA change establishes no automatic continuity of credentials, history or reputation.

## 6. Event set

The RA signs each event it submits to the Transparency Log. The event's `raId` identifies
the running RA instance that signed it. Another enrolled instance can sign a later
event for the same registration under its own `raId` ([ANS-4 §6](ans-4-transparency.md#6-producer-authentication)).
The event becomes visible to consumers when the log seals it.

New agent events omit TLSA from `dnsRecordsProvisioned`, even when an earlier signed event
listed it. TL readers MUST NOT require a TLSA entry. Deployments upgrade readers that require
TLSA before the RA starts omitting it. Existing registrations need no replacement event solely
to remove TLSA.

### 6.1 `AGENT_REGISTERED`

During `verifyDNS`, the RA submits the registration ID (`ansId`), assigned ANSName and
agent details to the TL before committing `ACTIVE` (§4.3). The event carries the authorized
certificate sets, verified DNS records, domain validation method, any declared metadata
hashes, and the expiry calculated under §7.3.

In V3, a server-only registration has an empty identity certificate array. A versionless
name omits `agent.version`. A versioned name carries the bare value,
such as `1.2.0`. The RA and TL MUST check that `ansName` matches the name formed from
`agent.host` and the optional version under ANS-2. The V2 management routes can publish
V3 events for existing registrations. The registration keeps its name and ID as it moves to
V3 under [ANS-4 §4.1](ans-4-transparency.md#41-agent-event-formats).

A worked example payload appears in the [ANS-1 worked examples](examples/ans-1-examples.md).

### 6.2 `AGENT_REVOKED`

Emitted when the AHP or RA revokes a registration. Payload includes `revocationReasonCode` — an RFC 5280
revocation reason name token (`KEY_COMPROMISE`, `AFFILIATION_CHANGED`, `SUPERSEDED`, `CESSATION_OF_OPERATION`,
`CERTIFICATE_HOLD`, `PRIVILEGE_WITHDRAWN`, `AA_COMPROMISE`) — and `revokedAt`. AHP submissions use the
friendlier short field name `reason`; the sealed event canonicalizes to `revocationReasonCode`.

### 6.3 `AGENT_RENEWED`

For each completed Server Certificate renewal (CSR or BYOC) or Identity Certificate rotation,
the RA MUST sign an `AGENT_RENEWED` event with `renewalStatus: SUCCESS`. It MUST atomically commit
the certificate change, operation completion, and signed event for delivery. API success can
precede TL sealing.

The RA MUST replay the original signed bytes on retry and deliver renewal snapshots for the same
registration in commit order unless revocation supersedes them. A queued renewal MUST NOT delay
revocation or restore a revoked registration.
A pending, failed, or cancelled operation MUST NOT replace current certificate evidence or
publish a successful renewal.

Each event MUST carry the complete certificate snapshot at commit, including any changes already
committed to the other group. Preserve current registration metadata, including applicable
`metadataHashes`. Include every still-valid certificate in each group, so both old and new
fingerprints are present during overlap. If all otherwise usable certificates in a required group
have expired, retain the original fingerprint and `notAfter` of the last one to expire.
The identity group is required only for a registration created with an Identity Certificate.
Calculate the snapshot's `expiresAt` under [§7.3](#73-expiry).

A newly constructed renewal after the RA adopts V3 uses V3. If the method needed for the
snapshot is missing, complete the owner proof under [§4.2.1](#421-completing-domain-proof-for-a-first-v3-event)
before committing the renewal.
V1 carries the primary fingerprints in `serverCert`
and, when applicable, `identityCert`. Its `validServerCerts[]` and `validIdentityCerts[]` arrays
carry each group's full snapshot with per-certificate `notAfter`. V2 and V3 carry the
certificate sets in `serverCerts[]` and `identityCerts[]`. V3 includes both arrays.
The event identifies the resulting certificate state without naming the operation. Its timestamp
alone cannot establish when the RA last verified domain control.

`AGENT_DEPRECATED` remains reserved in V1 and V2. The TL accepts it and derives `DEPRECATED`
status, but the reference RA has no operation that emits it.

### 6.4 Identity events (V2)

These events exist only when the RA implements the **optional** Verified Identity surface
([ANS-0 §12.2](ans-0-identity-anchor.md#122-optional-capability-verified-identities)); an RA
without it emits none of them and is fully conformant.

The Verified-Identity event family — `IDENTITY_VERIFIED`, `IDENTITY_UPDATED`, `IDENTITY_REVOKED`,
`IDENTITY_LINKED`, `IDENTITY_UNLINKED` — is defined by
[ANS-0 §8.1](ans-0-identity-anchor.md#81-the-identity-event-family-and-ingest) and sealed on the
**identity ingest lane** ([ANS-4 §5.3](ans-4-transparency.md#53-identity-surface)), not as part
of the agent event set above. These events are emitted by the identity API
(`/v2/ans/identities/*`), carry `SchemaVersion = "V2"`, and are indexed under `identityId` (and,
for link events, additionally under each named `ansId`). Verified Identity events keep their own event schema.

A linked agent's badge reflects its who-identities by a **read-time join** over these events
([ANS-0 §8.2](ans-0-identity-anchor.md#82-computed-reads-and-the-visibility-predicate)) — an
identity rotation or revocation seals exactly one event regardless of how many agents are linked,
and **no identity operation writes to an agent's event history** (nor the reverse). The agent
detail response gains a computed, optional `identities[]` array (the current-links view) that is
never stored on the registration; the list response carries no identities field.

## 7. Lifecycle operations

| Operation | Trigger | AHP submits | RA processes | Event submitted to TL | DNS effect |
| --- | --- | --- | --- | --- | --- |
| **Separate registration** | Owner chooses a distinct ANSName | A new registration request | Validates the requested name, owner, domain and credentials | `AGENT_REGISTERED` on activation | AHP publishes the new registration's records alongside those still in use |
| **Renewal (Server Certificate)** | Certificate approaching expiration | A renewal submission (CSR or BYOC) on the renewal routes | Validates domain control (DNS-01 TXT or HTTP-01) and issues the CSR certificate or accepts the BYOC certificate | `AGENT_RENEWED` (§6.3) | None |
| **Identity-certificate rotation** | Key roll on an `ACTIVE` identity-bearing registration | A fresh `csrPEM` | Issues a new Identity Certificate at the private CA. The prior certificate remains valid until it expires. If the first V3 snapshot needs a validation method, §4.2.1 applies. A registration created without an Identity CSR is ineligible (`409 IDENTITY_CSR_NOT_PERMITTED`). | `AGENT_RENEWED` (§6.3) | None |
| **Revocation** | Agent shutdown or version retirement | `reason` (RFC 5280 reason name token) | Revokes Identity Certificates at the issuing private CA (Server Certificates are not revoked at their issuer) and transitions the registration | `AGENT_REVOKED` | The AHP applies `dnsRecordsToRemove` under the [ANS-3 cleanup rules](ans-3-dns-publication.md#3-record-set-and-child-label-structure) |

On Server Certificate renewal, the RA may rely on a still-valid ACME authorization if it can
establish that the same authenticated owner proved control of the registered host. A
challenge-free order on a CA account shared across owners is insufficient on its own. If
the issuer requires a new challenge, the owner must also satisfy it before issuance (§4.2).

### 7.1 Service releases and coexistence

An ordinary software release requires no registration action. Existing registrations, including
versioned ones, keep their name, host and registration ID across releases and credential changes.
The owner must continue to satisfy the domain, authorization and publication requirements for any
registration operation it requests. A release cannot renew proof of domain control.

If the owner chooses a separate registration on the same host, the RA applies the
[ANS-2 coexistence rules](ans-2-versioned-naming.md#23-coexistence). To retire a registration
that another replaces, the owner revokes the old registration with reason `SUPERSEDED`. The
TL records `AGENT_REVOKED` and the old registration's status becomes `REVOKED`, a terminal
state. Before removing a listed ANS record value, the owner checks whether another registration
uses it or has been asked to publish it for activation ([ANS-3 §3](ans-3-dns-publication.md#3-record-set-and-child-label-structure)).
A verifier holding an earlier status token can continue to accept it within the [ANS-6 freshness limits](ans-6-agent-authentication.md#111-revocation-latency).

### 7.2 Registrations without an Identity Certificate

`identityCsrPEM` is optional. When omitted, the agent registers, activates, and operates on its Server
Certificate alone: verify-acme succeeds with no identity issuance, renewal covers the Server Certificate
exactly as for any other registration, and revocation finds no Identity Certificates to revoke. The choice is
permanent for that registration — the rotation operation refuses agents that registered without an Identity
CSR (§7 table); the owner needs a separate registration to obtain an Identity Certificate.

### 7.3 Expiry

For both `AGENT_REGISTERED` and `AGENT_RENEWED`, the RA MUST calculate `expiresAt` from the
certificates in that event. Take the latest certificate expiry within each required group, then
the earliest of those group expirations.

```text
serverExpiry   = max(server certificate notAfter values)
identityExpiry = max(identity certificate notAfter values)
expiresAt      = min(serverExpiry, identityExpiry)
```

`notAfter` and `expiresAt` MUST be compared as RFC 3339 instants, normalizing offsets to UTC rather than
ordering their text representations. A certificate's validity period includes its `notAfter`
(RFC 5280 §4.1.2.5). A group has lapsed due to expiration when the current instant is later than
its latest `notAfter`.

"Latest" means the furthest `notAfter` in the group. Once sealed, each event retains its original
certificate evidence and `expiresAt`, including after a later renewal, expiry, or revocation.
The same calculation applies to V1, V2 and V3.

Server Certificates are required. Identity Certificates are required for a registration that opted
into Identity Certificates; for a registration created without them ([§7.2](#72-registrations-without-an-identity-certificate)),
`expiresAt = serverExpiry`. Every required group MUST contain at least one certificate in each
snapshot. The RA MUST NOT omit a required group to extend validity or substitute an expiry for
an undefined `max()`.

On a registration whose stored RA status remains `ACTIVE`, expiry of another required certificate group
MUST NOT by itself block Server Certificate renewal. If either operation changes one group while
the other remains lapsed, the new snapshot still yields `EXPIRED`. See the
[partial-renewal example](examples/ans-1-examples.md#a5-renewal-while-the-other-certificate-group-is-expired).

An older certificate expiring during an overlap period does not expire the registration while each
required group still has a valid replacement in the sealed evidence. Each certificate remains subject to
its own validity and revocation checks: the aggregate expiry does not extend an individual certificate's
validity or make a revoked certificate usable. See the [overlap example](examples/ans-1-examples.md#a4-certificate-expiry-during-overlap).

Certificate lapse on an `ACTIVE` registration leaves the RA state unchanged and emits no event. The TL
derives `WARNING` and `EXPIRED` at read time from the current certificate snapshot's `expiresAt`
([ANS-4 §5.2](ans-4-transparency.md#52-receipts-status-tokens-checkpoints)). The RA's expiry sweep applies only to
pending registrations: a lapsed `PENDING_VALIDATION` row is retired to `EXPIRED` without a TL event.

## 8. RA key management

| Principle | Rule |
| --- | --- |
| Agent keys | The RA never generates, handles, or accesses an agent's private keys. Registration intake is CSR- or BYOC-based; the AHP owns its key lifecycle |
| RA producer keys | Each RA instance MUST have at least one active public key registered with the ANS-4 TL before submitting events. Rotation uses an overlap window: new keys are registered with future `valid_from` dates; both old and new remain active during the transition. Producer private keys never leave the RA instance |

Producer-key expiry and revocation both gate **new** ingest — an expired or revoked key can no longer sign events the TL will accept. Already-sealed events are unaffected: the log is append-only, and verifiers check the TL's own attestations, receipts, and checkpoints against `/root-keys`, not producer keys.

Producer-key rotation procedure:

1. Generate the new producer key pair under the RA's key manager. The reference implementation ships a file-based ECDSA P-256 key manager; cloud-KMS adapters slot in at the port boundary.
2. Register the public key with the TL (`POST /internal/v1/producer-keys`, admin-gated). `valid_from` (set to the rotation cutover time) and `expires_at` are both required, and `valid_from` must precede `expires_at`.
3. Continue signing with the old key until cutover; the RA's signing identity is its configured `{keyId, raId}` attestation pair.
4. At cutover, switch the RA's configuration to the new key. The old key remains registered and inside its validity window, so in-flight outbox events replaying their persisted signatures still verify at ingest.
5. Revoke the old key (`DELETE /internal/v1/producer-keys/{key_id}`) once no in-flight events reference it. Revocation stops the key from authorizing new ingest; previously-sealed events remain verifiable through the TL's own attestations and receipts.

## 9. Conformance

A conformant ANS-1 implementation:

1. Exposes a `RegistrationService` whose register operation accepts the registration request (§4.1) and returns the pending registration with its domain-control challenges.
2. Verifies the owner's domain control on registration and Server Certificate renewal (§§4.2, 7),
   and obtains a fresh proof when a required validation method cannot be recovered at V3 cutover (§4.2.1).
3. Gates Identity Certificate issuance on the presence of a pending Identity CSR (the verify-acme rule, §4.2), never unconditionally on lifecycle entry.
4. Enforces ANSName uniqueness and coexistence at registration under ANS-2 §2.3.
5. Never generates, holds, or accesses an agent's private keys, and does not persist proven public keys as live state (key transience per [ANS-0 §4](ans-0-identity-anchor.md#4-the-verified-identity-object)).
6. Emits `AGENT_REGISTERED` at activation, `AGENT_RENEWED` on completed server renewal or identity rotation (§6.3), and `AGENT_REVOKED` at revocation. Signs each event once and replays its exact bytes and signature on retry.
7. Honors the lifecycle state machine (§4.4).
8. Exposes an owner-scoped `list(filter)` operation that supports `agentHost` filtering.

## 10. Security considerations

### 10.1 Reputation continuity and operator changes

When a domain transfers ownership, the FQDN persists but the operator does not. Reputation accumulated under
the old operator must not silently transfer to the new one. Domain validation is required on each
new registration and Server Certificate renewal, subject to ACME authorization reuse (§7).
A failed proof fails that renewal. The existing certificates lapse on their own schedule, and the
TL derives `WARNING` and `EXPIRED` at read time. Revoking a live registration is an operator or
RA action (`AGENT_REVOKED`). Consumers measuring domain-control staleness need evidence of when
validation occurred. An `AGENT_RENEWED` timestamp alone cannot establish that time (§6.3).

### 10.2 Failure modes

| Scenario | Consequence | RA response |
| --- | --- | --- |
| AHP unavailable for extended period | Certificates expire; TLS fails | The RA cannot auto-renew (the AHP owns its private keys). RA state is unchanged; the TL derives `WARNING` and then `EXPIRED` at read time from the sealed `expiresAt` |
| TL unavailable during activation | The registration remains `PENDING_DNS` | Return `503 TL_UNAVAILABLE`. The AHP can retry `verifyDNS` (§4.3). |
| TL unavailable after server renewal or identity rotation | The certificate change commits locally with its signed snapshot queued for delivery | Retry the original signed bytes unless revocation supersedes the renewal (§6.3). |
| TL unavailable during an identity-lane write (ANS-0) | The write fails closed | Return `503 TL_UNAVAILABLE`. |

## Appendix A: Worked examples (non-normative)

Non-normative worked examples (registration request, event payloads) live at [`examples/ans-1-examples.md`](examples/ans-1-examples.md).

## References

- ANS-0 specification: [`ans-0-identity-anchor.md`](ans-0-identity-anchor.md) — the proof-of-control gate, the Verified Identity object, identity links, and the [identity profiles](identity-profiles/).
- ANS-2 specification: [`ans-2-versioned-naming.md`](ans-2-versioned-naming.md) — ANSName form, Identity Certificate binding.
- ANS-3 specification: [`ans-3-dns-publication.md`](ans-3-dns-publication.md) — DNS record emission per registration.
- ANS-4 specification: [`ans-4-transparency.md`](ans-4-transparency.md) — TL append, receipt.
- ANS-5 specification: [`ans-5-integrity-monitoring.md`](ans-5-integrity-monitoring.md) — verification worker contract.
- [RFC 1123](https://www.rfc-editor.org/rfc/rfc1123): Host requirements (FQDN syntax).
- [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339): Timestamp representation and ordering.
- [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280): X.509 (certificate validity and revocation reason codes).
- [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515): JWS (signature envelope).
- [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517): JWK (JSON Web Key).
- [RFC 8555](https://www.rfc-editor.org/rfc/rfc8555): ACME (FQDN domain-control proof).
- [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785): JCS canonicalization.
