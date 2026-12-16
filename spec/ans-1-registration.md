# ANS-1: Registration & Lifecycle

Spec: ANS-1 (Registration & Lifecycle)
Audience: implementers building an ANS-conformant Registration Authority (RA)

## 1. Scope

A registration binds an agent's FQDN to its name, endpoints and authorized certificates. ANS-1 defines who may create or change that binding, when the RA checks domain control, and what it publishes to the Transparency Log.

The FQDN is the agent's primary anchor under [ANS-0](ans-0-identity-anchor.md). An operator can also link a Verified Identity under that specification. The rules for ANSNames and certificate admission are in [ANS-2](ans-2-versioned-naming.md).

## 2. Terminology

- **Registration**: an aggregate the RA owns, identified by `agentId`, carrying the ANSName (the host with an optional version prefix), operational metadata, status, and lifecycle history.
- **AHP (Agent Hosting Platform)**: the operator that hosts the agent's code and manages its DNS and certificates. Submits the registration request.
- **Lifecycle event**: an RA-signed record of registration, profile or endpoint update, certificate change, deprecation, or revocation.
- **Identity Certificate**: an optional X.509 leaf certificate whose private key can authenticate an agent as a caller. The owner authorizes a particular leaf for a particular registration.

## 3. The registration interface

The V2 management API provides owner-authenticated operations to register an agent, complete domain and DNS verification, inspect a registration, update its profile and endpoints, manage its certificates, and revoke it. The same registration identifier follows the agent through certificate changes.

The `agentHost` field is the operational FQDN used in the registration's ANSName and DNS records.

## 4. Registration sequence

The AHP submits its registration and follows the RA's next steps. Before activation the RA confirms domain control, obtains or admits the certificates, and verifies the DNS records published by the AHP.

### 4.1 Step 1 — pending registration

The AHP submits a registration request:

| Group | Field | Required | Description |
| --- | --- | --- | --- |
| **Identity** | `agentHost` | Yes | Operational FQDN (RFC 1123) |
| | `version` | No on V2 | Include a bare version such as `1.0.0` to select a versioned ANSName. The V1 registration request still requires a version. |
| | `agentDisplayName` | Yes | Human-readable name (1–64 characters) |
| | `agentDescription` | No | Brief capability description (max 150 chars) |
| **Endpoints** | per-endpoint `protocol` | Yes | `A2A`, `MCP`, or `HTTP-API` (1–8 endpoint records on V2) |
| | per-endpoint `agentUrl` | Yes | The endpoint URL; its hostname MUST equal `agentHost` (case-insensitive) |
| | per-endpoint `metaDataUrl` | No | Protocol metadata location. Its hostname MUST equal `agentHost` (case-insensitive) |
| | per-endpoint `metaDataHashes` | No | Set of up to four distinct `SHA256:<64 lowercase hex>` digests for this location, declared by the owner. The RA validates the format. A nonempty set requires a metadata URL |
| | per-endpoint `metaDataHash` | No | Legacy singleton input. Supplying both forms is invalid |
| | per-endpoint `documentationUrl` | No | Developer documentation |
| | per-endpoint `functions` | No | Function declarations: `id`, `name`, optional `tags` |
| | per-endpoint `transports` | No | `STREAMABLE-HTTP`, `SSE`, `JSON-RPC`, `GRPC`, `REST`, `HTTP` |
| **Discovery** | `discoveryProfiles` | No | The DNS record families the RA emits for this registration, per [ANS-3 §6](ans-3-dns-publication.md#6-discovery-profiles). Defaults to `ANS_DNSAID` |
| **Certificates** | `identityCsrPEM` | No | CSR for private Identity Certificate issuance, where offered |
| | `identityCertificatePEM` (+ optional `identityCertificateChainPEM`) | No | Owner-supplied Identity Certificate (BYOC). Supply at most one of the identity CSR and leaf |
| | `serverCsrPEM` | Conditional | CSR for the RA-issued Server Certificate |
| | `serverCertificatePEM` (+ optional `serverCertificateChainPEM`) | Conditional | BYOC Server Certificate. Exactly one of `serverCsrPEM` / `serverCertificatePEM` MUST be present |

The RA MUST enforce the field constraints above. V2 accepts repeated protocols under the location,
digest and size rules in §7.4. V1 accepts a single endpoint per protocol and returns
`422 DUPLICATE_PROTOCOL` for repeats.

The requested name and owner MUST meet the [ANS-2 naming and coexistence rules](ans-2-versioned-naming.md#23-coexistence). A name already assigned returns `409 ANS_NAME_TAKEN`. A host held by another account returns `409 AGENT_HOST_TAKEN`.

If the request is valid, the RA assigns an `agentId` (UUID v4), constructs the ANSName under ANS-2, and returns the next steps. The owner can omit both identity inputs and add an Identity Certificate later. A supplied chain MUST accompany a leaf for the same role. Certificate admission follows [ANS-2 §3](ans-2-versioned-naming.md#3-the-identity-certificate).

### 4.2 Step 2 — verify-acme (domain control and certificate issuance)

The RA MUST establish that the authenticated owner controls the registered FQDN. It reuses a qualifying proof under §4.2.1 or gives the owner a DNS-01 or HTTP-01 challenge. This applies whether the owner supplies a certificate or requests one.

With BYOC, the RA checks the supplied certificate. When the owner requests issuance or renewal through the RA, the issuer's validation requirements also apply. A public CA may require a fresh ACME challenge even when the owner has reusable ANS proof. The same challenge can satisfy both when it meets §4.2.1 and the issuer's requirements.

Once domain control and certificate admission are complete, the RA returns the production DNS records to publish and the registration advances to `PENDING_DNS`. Where issuance is pending, the owner follows the RA's next steps to obtain its result.

#### 4.2.1 Reusing domain proof

The RA MUST scope proof to the **authenticated owner account at that RA** and the validated domain. A
successful check is reusable from the time of verification up to, but excluding, its deadline. The RA MUST
publish its reuse period, which MUST NOT exceed 30 days. Earlier invalidation takes effect immediately.
Registering another agent, changing credentials, or retrying a request does not restart the clock.

| Successful check | What the same account can register or update during the window |
| --- | --- |
| DNS-01 for `example.com` | `example.com` and descendants such as `support.example.com` and `api.support.example.com` |
| HTTP-01 for `support.example.com` | Only `support.example.com` |

Compare canonical DNS names by whole labels. A child never covers its parent or siblings, and a public
suffix cannot be a proof scope. A CA service account shared by many customers cannot supply proof on their
behalf. Proof does not pass between owner accounts. If the RA cannot establish the original account,
domain, method, verification time, and deadline, it MUST obtain fresh proof. Each certificate must still
cover its own registration's host.

At acceptance of a registration, ordinary update, or credential addition, the RA MUST verify that the authenticated owner has eligible proof. That check applies even if issuance or another step took time. A change already accepted can be published after the window closes.

If an update needs fresh proof, the RA returns `409 DOMAIN_VALIDATION_REQUIRED` with the validation URL. The owner can inspect the proof scope and deadline in registration detail. To validate independently of issuance:

1. Start a challenge at `POST …/{agentId}/domain-validation`. The target defaults to the agent host. For DNS-01 the owner can select a DNS ancestor.
2. Complete the challenge at `POST …/{agentId}/verify-acme` with its validation identifier. The RA MUST check the account, registration, domain, method, and challenge expiry. A successful retry of a completed challenge retains the original deadline.
3. Retry the desired update against the current registration. Completing validation itself does not apply a delayed mutation. A failed check leaves published state and any earlier, unexpired proof intact.

Proof expiry alone has no effect on discovery, published status, or authentication. Reading a registration, refreshing its status evidence, retiring a credential, and revoking the registration do not require fresh domain proof.

### 4.3 Step 3 — verify-dns (activation)

After publishing the ANS records, the AHP calls `verifyDNS(agentId)`. The RA checks live DNS
against the records it announced under [ANS-3 §4](ans-3-dns-publication.md#4-activation-validations).
A DNSSEC-authenticated mismatch in those records blocks activation. For SVCB and HTTPS records,
the sealed event includes `dnsRecordsProvisioned[].dnssecVerified` when the resolver authenticated
the answer. An active registration can still fail a client's DANE check.

Activation requires verified DNS records and eligible domain proof under §4.2.1.
The RA then signs and submits `AGENT_REGISTERED` to the TL. It MUST wait for
acknowledgement of the seal before committing `ACTIVE` or reporting success. If acknowledgement
is lost, a retry of `verifyDNS` submits the original signed bytes.

### 4.4 The state machine

```text
                ┌────────────────────┐
                │ PENDING_VALIDATION │──────────────┐
                └──────────┬─────────┘              │
                           │ domain control proven, │ lapses to EXPIRED /
                           │ credentials ready      │ cancel to REVOKED
                           ▼                        ▼
                    ┌──────────────┐         ┌───────────────────┐
                    │ PENDING_DNS  │────────▶│ EXPIRED / REVOKED │
                    └──────┬───────┘         └───────────────────┘
                           │ DNS verified and TL seal acknowledged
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

Revocation is terminal and repeated revocation is idempotent. A pending request that
fails or expires also ends permanently. Cancellation MUST prevent further activation
submissions and any in-flight `verifyDNS` from committing `ACTIVE`. The RA refuses an
owner's request to cancel a registration still awaiting its initial domain challenge
(`CANNOT_CANCEL`).

If `AGENT_REGISTERED` may have reached the TL, the RA MUST durably record the cancellation and
reconcile the submission with the TL. A missing acknowledgement alone does not establish failure.
If the event seals, the RA MUST queue a signed `AGENT_REVOKED` for delivery before clearing the
cancellation record. If activation was never submitted or definitively failed without sealing,
there is no public registration to revoke. The outcome determines when the RA can release
a versionless name under [ANS-2 §2.3](ans-2-versioned-naming.md#23-coexistence).

After activation the TL can report `EXPIRED` because the registration has no usable certificate in a required role. This status is recoverable on the existing registration (§7.3). The TL recognizes `AGENT_DEPRECATED`. The management API defines no operation to request deprecation. Certificate changes on an activated registration produce renewal events (§6.3).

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
hashes, and the expiry calculated under §7.3. New registrations include the complete endpoint snapshot (§6.5).

In V3, a server-only registration has an empty identity certificate array. A versionless
name omits `agent.version`. A versioned name carries the bare value,
such as `1.2.0`. The RA and TL MUST check that `ansName` matches the name formed from
`agent.host` and the optional version under ANS-2. The V2 management routes can publish
V3 events for existing registrations. The registration keeps its ID, name and FQDN when
its first V3 event seals under [ANS-4 §4.1](ans-4-transparency.md#41-agent-event-formats).
Verified Identity events keep their own format (§6.4).

An existing credential keeps its original certificate. If its DNS SAN does not cover the
registered host, it cannot be admitted as a replacement or used under the revised
authentication rules. The owner can retire it and authorize a qualifying leaf on the same
registration.

### 6.2 `AGENT_REVOKED`

Emitted when the AHP or RA revokes a registration. Payload includes `revocationReasonCode` — an RFC 5280
revocation reason name token (`KEY_COMPROMISE`, `AFFILIATION_CHANGED`, `SUPERSEDED`, `CESSATION_OF_OPERATION`,
`CERTIFICATE_HOLD`, `PRIVILEGE_WITHDRAWN`, `AA_COMPROMISE`) — and `revokedAt`. AHP submissions use the
friendlier short field name `reason`; the sealed event canonicalizes to `revocationReasonCode`.

### 6.3 `AGENT_RENEWED`

When a certificate change is completed for an activated registration, the RA MUST sign
an `AGENT_RENEWED` event with `renewalStatus: SUCCESS`. It MUST commit the change, its
completion and the signed event for delivery together. The RA may report success before
the event is sealed. Verifiers see the new certificate set once the TL seals it.

Every new certificate change uses V3. The snapshot includes both `serverCerts` and
`identityCerts`, even when retiring the last binding leaves a role empty. For earlier signed
renewals, V2 can omit `identityCerts` for a server-only registration. V1 identifies the
primary certificates in `serverCert` and `identityCert`. Its `validServerCerts` and
`validIdentityCerts` arrays, when present, carry the rotation sets.

Include any changes already committed to the other role and calculate `expiresAt` under §7.3.
Preserve the DNS and metadata attestations, omitting any historical
TLSA entries from `dnsRecordsProvisioned`. Each remaining binding keeps its recorded
certificate facts. The event timestamp alone cannot establish when the RA last verified
domain control.

For an addition or replacement, record the method of the proof that authorizes the change
under §4.2.1. If the RA has no eligible proof, the owner completes a new challenge. A retirement
preserves the recorded `domainValidation` method. If the method was never recorded
for an existing registration, a V3 renewal MAY omit it only when the change removes
previously authorized bindings and leaves the others unchanged in their existing roles.
[ANS-4 §4.1](ans-4-transparency.md#41-agent-event-formats)
defines how the TL checks the retirement against the preceding evidence.

The RA MUST publish certificate changes for a registration in commit order and replay the
original signed bytes on retry. An unsealed renewal MUST NOT delay publication of a
terminal `AGENT_REVOKED` or restore a revoked registration. A retry, concurrent
renewal or cancellation MUST NOT restore a retired binding or replace newer certificate
evidence. A pending, failed or cancelled operation and an idempotent repeat produce no
new renewal event. Earlier sealed events remain available in the audit history.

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
for link events, additionally under each named `ansId`).

A linked agent's badge reflects its who-identities by a **read-time join** over these events
([ANS-0 §8.2](ans-0-identity-anchor.md#82-computed-reads-and-the-visibility-predicate)) — an
identity rotation or revocation seals exactly one event regardless of how many agents are linked,
and **no identity operation writes to an agent's event history** (nor the reverse). The agent
detail response gains a computed, optional `identities[]` array (the current-links view) that is
never stored on the registration; the list response carries no identities field.

### 6.5 `AGENT_UPDATED` and endpoint snapshots

The RA MUST sign an `AGENT_UPDATED` event for each accepted change to the profile or endpoints.
The registration ID, host, assigned ANSName, lifecycle state, certificate bindings and `expiresAt`
stay fixed. Only a credential operation can change a binding (§6.3).

The first activation or update under these rules includes the complete profile and endpoint set in
the [V3 event](../api/tl-response-schema-v3.json). Set `agent.name` to the display name and
`agent.description` to the description, omitting it when empty. Each `attestations.endpointMetadata`
entry carries the service attributes (§7.4), its metadata URL when present and an explicit
`metaDataHashes` array. An empty array authorizes no document. The optional protocol map follows
the lossless projection in [ANS-6 §4.4](ans-6-agent-authentication.md#44-status-token).

Include both certificate arrays with all recorded certificate facts, the domain-validation method
used for the change, DNS evidence and expiry. Once a registration carries the endpoint collection,
every subsequent event except revocation MUST carry the current profile and complete collection.
A certificate change preserves them, including when the owner retires the last binding in a role.

The RA MUST serialize updates and credential changes per registration. At commit, read the current
profile, endpoints, credentials and lifecycle. Repeat any DNS check whose inputs changed. Commit
the resulting state and its signed event for durable publication atomically. Distinct commits
that recreate an earlier snapshot MUST have distinct inner event bytes. Use sufficient timestamp
precision and preserve uniqueness across restarts. Publish in commit order and retry the original
signed bytes. A timeout does not undo a commit. An unsealed update MUST NOT delay terminal
revocation or restore a revoked registration.

## 7. Lifecycle operations

The authenticated owner can update the profile and endpoints (§7.4) and manage each certificate role separately. Certificate changes preserve the registration's identity and history. Registering under another ANSName creates an independent registration (§7.1).

Revoking an activated registration produces `AGENT_REVOKED` and is terminal. The owner applies
`dnsRecordsToRemove` under the [ANS-3 cleanup rules](ans-3-dns-publication.md#3-record-set-and-child-label-structure).
Registration revocation does not revoke imported certificates at their
issuers or withdraw a binding on another registration. The RA's private issuer may separately revoke its
own certificates under its issuer policy, taking other authorized uses of a shared leaf into account.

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

### 7.2 Managing certificate bindings

The authenticated owner of an activated, unrevoked registration can add or retire a certificate. These operations remain available when the registration's published certificates have expired or its last server binding has been retired.

| Operation under `/v2/ans/agents/{agentId}` | Owner supplies |
| --- | --- |
| `POST /certificates/identity` | Exactly one of `identityCertificatePEM` or `csrPEM` (private issuance, where offered). An imported leaf may include `identityCertificateChainPEM`. |
| `POST /certificates/server/renewal` | Exactly one of `serverCertificatePEM` or `serverCsrPEM`. An imported leaf may include `serverCertificateChainPEM`. Follow the returned next steps, including `/renewal/verify-acme` when required. |
| `DELETE /certificates/identity/{fingerprint}` | SHA-256 of the complete DER leaf, as 64 lowercase hexadecimal characters without a prefix |
| `DELETE /certificates/server/{fingerprint}` | The fingerprint in the same form for the server role |

For an addition, the RA MUST verify owner authorization, reusable domain proof (§4.2.1), and certificate
admission (ANS-2 §3). A CSR requests issuance. An imported leaf authorizes the holder of its private key
to use it for this registration and role. The owner need not hold that key or produce a separate
enrollment signature. The holder proves possession at authentication. A revised leaf, even with the same
key, has a different fingerprint and requires a new binding.

During a planned rotation, add the replacement, wait for its fingerprint to appear in fresh signed evidence, switch to it, then retire the old leaf. Both bindings remain authorized during overlap, subject to their own validity.

To contain a compromised key, an owner can retire it first, even when domain proof has lapsed. Retire every affected leaf using that key in each registration and role, then authorize a replacement with a new key. Removal is scoped to the named registration, role and fingerprint. The same leaf can still be authorized elsewhere or in the other role.

For a legacy registration whose domain-validation method was never recorded, the owner
can still retire a binding under §6.3.

A retirement returns `202` when accepted for publication. Repeating it for a known retired binding
succeeds without another event. An unknown binding in the named role returns `404`. Cancelling a pending
server renewal only cancels that request. A mutation's management response does not establish that the
change is visible to peers. The owner can confirm the resulting certificate set in the TL. Older signed
status evidence remains usable until its normal freshness or certificate-validity limit under ANS-6.

### 7.3 Expiry

A usable Server Certificate is required at activation and for continued eligibility.
The identity role counts from the time an Identity Certificate is authorized until the
last identity binding is explicitly retired, even if its certificate has expired.

For `AGENT_REGISTERED`, `AGENT_UPDATED` and `AGENT_RENEWED` snapshots with at least one server binding,
the RA MUST take the latest `notAfter` in each nonempty role and set `expiresAt` to the
earliest of those role expirations. If only server bindings remain, their latest
`notAfter` sets `expiresAt`. Compare RFC 3339 instants in UTC. A certificate is valid
through its `notAfter` instant (RFC 5280 §4.1.2.5).

When every certificate in a required role has expired, the RA MUST retain at least the
last-expiring leaf with its original fingerprint and `notAfter` until replacement or
explicit retirement. Expiry alone cannot extend the registration's lifetime. Retiring the
last Identity Certificate leaves the registration without an ANS caller credential. It can
still serve as a callee if a usable Server Certificate remains.

The owner MAY retire the last Server Certificate. For every renewal with an empty
`serverCerts` array, the RA MUST set `expiresAt` to that event's `timestamp`, including
when only the identity bindings change. The registration is `EXPIRED` as soon as the
snapshot seals, including at the timestamp itself. Discovery MUST exclude it from active
results. The RA MUST permit recovery under the same registration identifier.

A published expiry never extends an individual certificate's validity. Certificate lapse
on an activated registration leaves its RA state unchanged and produces no event. The TL
derives public status from the current snapshot under [ANS-4 §5.2](ans-4-transparency.md#52-receipts-status-tokens-checkpoints).
The owner may renew either role while the other is expired. If a required role remains
lapsed, the registration still reports `EXPIRED`. A complete snapshot restoring every
required role can restore eligibility on the same registration. Revocation is permanent.
See the [overlap and partial-renewal examples](examples/ans-1-examples.md#a4-certificate-expiry-during-overlap).

### 7.4 Updating registration data

Under `/v2/ans/agents/{agentId}`, authenticated owners GET and PUT two resources.
GET returns the accepted local representation and a strong ETag scoped to the registration,
resource and revision. The endpoint resource returns normalized plural hash sets. An absent
legacy description reads as the empty string.

| Resource | Complete replacement body |
| --- | --- |
| `/profile` | Both `agentDisplayName` (1–64 characters) and `agentDescription` (0–150). The empty description clears it |
| `/endpoints` | `endpoints` with 1–8 records. Each contains `protocol`, `agentUrl`, and optional `metaDataUrl`, hashes, `documentationUrl`, `functions` and `transports` under §4.1 |

A service is identified by `(protocol, agentUrl)`. Each metadata location for that service has
its own record keyed by `(protocol, agentUrl, metaDataUrl)`. Omission represents a service without
a metadata URL. Such a record MUST be its service's only record. Multiple metadata locations for a service
MUST agree on its documentation, functions and transports. Repeated protocols at distinct service
URLs are valid. Compare protocol enum values and published URL strings exactly after RA admission.
The RA MUST reject duplicate tuples and ambiguous URL spellings. For comparison it lowercases
scheme and DNS host, elides the default port, and treats an empty path as `/`. It MUST return and
seal those normalized URLs, preserve path case and query, and reject userinfo, fragments and
dot segments (including percent-encoded dot segments).

Service and metadata hosts MUST equal the registered FQDN and be covered by the DNS SANs of the
Server Certificate and any Identity Certificate per ANS-2 (including valid wildcard coverage).
A metadata URL MUST use HTTPS. A documentation URL is informational. A replacement removes
omitted records and digests. Omitted hashes become an empty set. Reject duplicate digests, both hash
forms together, unknown, immutable or null fields, and invalid nested fields with 422. Certificate,
ownership, state, version, discovery profile, IDs and timestamps have no generic update operation.

1. Enforce owner authorization for reads and writes. A PUT MUST present the current strong ETag
   from the same resource in `If-Match`. Return 428 for a missing header and 412 for a failed
   match (including a weak tag, wildcard, or tag for another resource). At commit recheck the
   precondition, eligibility and proof. Only an active, non-deprecated registration with a
   usable certificate in every required role can accept an edit. Otherwise return
   `409 REGISTRATION_NOT_ELIGIBLE`. If migration finds a newer certificate family at the RA,
   establish that family in the TL through its own certificate transition before the metadata change.
2. At commit require and record the owner's eligible domain proof under §4.2.1. If fresh proof
   is needed, return `409 DOMAIN_VALIDATION_REQUIRED` with `details.validationUrl`. The owner
   completes the independent challenge and retries against current state. Proof expiry after
   acceptance does not interrupt publication.
3. If the first snapshot or the replacement changes required DNS, return `409 DNS_PUBLICATION_REQUIRED` with
   `details.dnsRecords` (the proposed records in the registration detail format) until the
   new records verify under ANS-3. Keep the current endpoint set usable through publication
   and preserve records needed by other registrations. Check the resulting signed event and
   status-token sizes under ANS-6 §4.4 before committing.
4. For a changed result, commit under §6.5 and return 202 with
   `{"status":"PENDING_PUBLICATION"}`. New evidence becomes visible after the TL seals it.
   For an identical eligible result, return 204 without another event. After a timeout, GET
   before retrying. A fresh GET supplies the ETag for the next write.

### 7.5 Discovery after an update

A public feed, Finder or catalog MUST derive discoverable fields from the published event-time
snapshot. It MUST NOT join old events to today's mutable management data or expose accepted but
unpublished values. For legacy events, omit unavailable annotations. On `AGENT_UPDATED`, replace
the registration's projected endpoints and invalidate any changed catalog representation's ETag.
Use the applicable published event time for `updatedAt`. Distinguish same-protocol services by URL
and keep each metadata URL with its service. A valid HTTP-only snapshot clears earlier A2A/MCP
results. A malformed update or failed read MUST NOT be interpreted as an authoritative empty result.

Preserve the established discovery identifier across renames, adoption, restarts and cold rebuilds.
A feed used for cold rebuild MUST supply the established mapping if consumers cannot reproduce it
from immutable registration history. Bind new identifiers to the registration independently
of its display text. Apply snapshots by registration ID in TL order, including during replay or
rebuild. Consumers MUST handle versionless registrations and exclude retired deployments.

## 8. RA key management

| Principle | Rule |
| --- | --- |
| Agent keys | The RA never generates, handles, or accesses an agent's private keys. Registration intake is CSR- or BYOC-based; the authorized key holder manages its private key |
| RA producer keys | Each RA instance MUST have at least one active public key registered with the ANS-4 TL before submitting events. Rotation uses an overlap window: new keys are registered with future `valid_from` dates; both old and new remain active during the transition. Producer private keys never leave the RA instance |

Producer-key expiry and revocation both gate **new** ingest — an expired or revoked key can no longer sign events the TL will accept. Already-sealed events are unaffected: the log is append-only, and verifiers check the TL's own attestations, receipts, and checkpoints against `/root-keys`, not producer keys.

To rotate a producer key, register the replacement public key with the TL before using it. Its validity interval must cover the intended signing period. Allow enough overlap for events already signed with the old key to reach the TL. When those publications finish, the RA can revoke the old key. Its retirement does not affect already sealed events.

## 9. Conformance

A conformant ANS-1 implementation:

1. Exposes the owner-scoped registration, verification, certificate management and revocation operations, and supports listing registrations by `agentHost`.
2. Enforces the domain proof, admission and DNS gates (§4) and the ANSName uniqueness and coexistence rules in [ANS-2 §2.3](ans-2-versioned-naming.md#23-coexistence).
3. Supports identity BYOC and registrations without identity credentials, including later addition or removal (§7.2). Any private identity issuance requires a valid CSR.
4. Never generates, holds, or accesses an agent's private key.
5. Publishes activation, credential changes, profile and endpoint updates and revocation under §6 and applies the recovery and expiry rules in §7.3.
6. Enforces conditional owner updates (§7.4) and derives public discovery from sealed snapshots (§7.5).

## 10. Security considerations

### 10.1 Reputation continuity and operator changes

A domain transfer does not transfer the registration's history, the prior owner's proof, or its authority to another account. The proof window governs acceptance of changes. A previously accepted, unchanged registration may continue to verify after the domain changes hands. Operators and RAs can explicitly revoke the registration. Peers enforce the resulting status under ANS-6.

### 10.2 Failure modes

| Scenario | Consequence | RA response |
| --- | --- | --- |
| AHP unavailable for extended period | Certificates expire; TLS fails | The RA cannot auto-renew (the key holder controls its private keys). RA state is unchanged; the TL derives `WARNING` and then `EXPIRED` at read time from the sealed `expiresAt` |
| TL unavailable during activation | The registration remains `PENDING_DNS` | Return `503 TL_UNAVAILABLE`. The AHP can retry `verifyDNS` (§4.3). |
| TL unavailable after an accepted credential, profile or endpoint change | The change commits locally with its signed snapshot queued for delivery | Retry the original signed bytes unless revocation supersedes the change (§§6.3, 6.5). |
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
