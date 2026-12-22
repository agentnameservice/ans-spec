# ANS-1 worked examples (registration request, AGENT_REGISTERED event, revocation)

Non-normative examples for ANS-1.

Identifier conventions by surface:

- **`agentId`** (RA API, `/v2/ans/agents/{agentId}` and `/v1/agents/{agentId}`): the agent *registration instance* UUID the RA assigns and uses on its management API.
- **`ansId`** (TL event payload): the same registration ID carried inside the sealed agent event.
- **`logId`** (TL envelope, UUIDv7): the *Transparency Log entry* identifier the TL assigns when it seals the event.

TL event payloads below follow the **V3 TL format**: certificates are carried as `identityCerts[]` / `serverCerts[]` arrays of `{fingerprint, type, notAfter}`, and `dnsRecordsProvisioned` is an array of `{name, type, data}` objects.

The owner imports one certificate for both roles. Its DNS SAN covers `support.example.com`,
and it has a P-256 signing key, a `digitalSignature` Key Usage and a `serverAuth` EKU.
The issuer permits reuse of the key. The certificate authenticates the HTTPS server.
The owner separately authorizes the same key for Method B through the identity binding.

## A.1 `AGENT_REGISTERED` event (V3 TL format)

```json
{
  "ansId": "550e8400-e29b-41d4-a716-446655440000",
  "ansName": "ans://support.example.com",
  "eventType": "AGENT_REGISTERED",
  "agent": {
    "host": "support.example.com",
    "name": "Acme Support Agent"
  },
  "attestations": {
    "identityCerts": [
      {
        "fingerprint": "SHA256:d2b71bc02f119a61611b77eadc44c23670917ac4f435fe4e1095d4e5209087ea",
        "type": "X509-EXTERNAL",
        "issuerRevocationStatus": "good",
        "sharedKey": false,
        "notAfter": "2026-10-05T18:00:00Z"
      }
    ],
    "serverCerts": [
      {
        "fingerprint": "SHA256:d2b71bc02f119a61611b77eadc44c23670917ac4f435fe4e1095d4e5209087ea",
        "type": "X509-DV-SERVER",
        "notAfter": "2026-10-05T18:00:00Z"
      }
    ],
    "dnsRecordsProvisioned": [
      {
        "name": "_ans.support.example.com",
        "type": "TXT",
        "data": "v=ans1; p=a2a; mode=direct; url=wss://support.example.com/a2a"
      },
      {
        "name": "support.example.com",
        "type": "HTTPS",
        "data": "1 . alpn=h2",
        "dnssecVerified": true
      },
      {
        "name": "_ans-badge.support.example.com",
        "type": "TXT",
        "data": "v=ans-badge1; url=https://transparency.ra.ansregistry.com/v1/agents/550e8400-e29b-41d4-a716-446655440000"
      }
    ],
    "domainValidation": "ACME-DNS-01",
    "metadataHashes": {
      "A2A": "SHA256:3b4f2c1a9e8d7b6c5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b"
    }
  },
  "expiresAt": "2026-10-05T18:00:00Z",
  "issuedAt": "2025-10-05T18:00:00.000000Z",
  "raId": "id-A",
  "timestamp": "2025-10-05T18:00:00.000000Z"
}
```

This registration omits the software version in its ANSName, signed event and both TXT records.
If it had instead been created with `version: "1.5.0"`, its name would be
`ans://v1.5.0.support.example.com`, its V3 `agent.version` would be `"1.5.0"` and both
TXT records would include `version=v1.5.0`.

The HTTPS record carries `dnssecVerified: true` because the resolver authenticated its
answer. TXT records omit that field. The `metadataHashes` map contains a digest for
each protocol whose endpoint supplied a `metaDataHash`.

## A.2 Registration with an imported Identity Certificate

The owner submits the same leaf in the two certificate fields of `POST /v2/ans/agents`. The PEM data is abbreviated.

```json
{
  "agentDisplayName": "Acme Support Agent",
  "agentDescription": "Customer support agent.",
  "agentHost": "support.example.com",
  "discoveryProfiles": ["ANS_TXT"],
  "endpoints": [
    {
      "protocol": "A2A",
      "agentUrl": "wss://support.example.com/a2a",
      "metaDataUrl": "https://support.example.com/.well-known/agent-card.json",
      "metaDataHash": "SHA256:3b4f2c1a9e8d7b6c5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b",
      "transports": ["STREAMABLE-HTTP", "SSE"],
      "functions": [{ "id": "lookupOrder", "name": "Lookup Order", "tags": ["order", "support"] }]
    }
  ],
  "identityCertificatePEM": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----",
  "serverCertificatePEM": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"
}
```

The request omits `version`, so the registration gets the versionless name
`ans://support.example.com`.

To withdraw only the caller credential, the owner sends
`DELETE /v2/ans/agents/550e8400-e29b-41d4-a716-446655440000/certificates/identity/d2b71bc02f119a61611b77eadc44c23670917ac4f435fe4e1095d4e5209087ea`.
After publication, the new `AGENT_RENEWED` snapshot has `identityCerts: []` and still lists the
leaf in `serverCerts`. A fresh status token has an empty array at label 6 and retains that server
fingerprint at label 7. Peers can still verify the service as a callee.

## A.3 Revocation request

```json
{
  "reason": "CESSATION_OF_OPERATION",
  "comments": "Service is being retired."
}
```

Submitted to `POST /v1/agents/{agentId}/revoke` (V2: `POST /v2/ans/agents/{agentId}/revoke`). `reason` is required (an RFC 5280 revocation reason name token); `comments` is optional, max 200 chars. The sealed `AGENT_REVOKED` event canonicalizes `reason` to `revocationReasonCode` so the immutable record is unambiguous.

Suppose the RA has already accepted a server renewal but the TL has not sealed it. The RA can
publish the revocation immediately. Once it seals, the TL reports `REVOKED` and returns HTTP
410 for the status token. Retrying the earlier renewal cannot restore this registration.

## A.4 Certificate expiry during overlap

At `2026-11-01T00:00:00Z`, an Identity Certificate rotation adds a second Identity Certificate
while two Server Certificates are still valid. The sealed `AGENT_RENEWED` snapshot includes all
four. All expiry dates below mean `00:00:00Z` on that date.

| Certificate group | First certificate expires | Second certificate expires | Latest group expiry |
| --- | --- | --- | --- |
| Server | 2026-12-01 | 2027-01-01 | 2027-01-01 |
| Identity | 2027-10-01 | 2027-12-01 | 2027-12-01 |

Applying [ANS-1 §7.3](../ans-1-registration.md#73-expiry):

```text
serverExpiry   = max(2026-12-01, 2027-01-01) = 2027-01-01
identityExpiry = max(2027-10-01, 2027-12-01) = 2027-12-01
expiresAt      = min(2027-01-01, 2027-12-01) = 2027-01-01
```

The badge now carries all four fingerprints. A status token issued on November 1 lists both
Identity Certificates and both Server Certificates. A token issued before the rotation cannot
authorize the new Identity Certificate.

A token issued at `2026-11-30T23:30:00Z` with a configured one-hour lifetime lists all four
fingerprints. The first Server Certificate expires 30 minutes later, so the token's `exp` is
`2026-12-01T00:00:00Z`. A token issued one second after that instant lists only the second
Server Certificate and both Identity Certificates. The badge retains all four fingerprints
and its attested `expiresAt` of `2027-01-01T00:00:00Z`. The Server Certificate group's validity includes
`2027-01-01T00:00:00Z`; it lapses only when the current instant is later than that boundary.

If no Identity Certificate is authorized, only the server group participates. In this example its expiry is `2027-01-01T00:00:00Z`. If an authorized identity group expires, it continues to count until the owner replaces or explicitly retires its bindings.

## A.5 Renewal while the other certificate group is expired

At activation, an identity-bearing registration sealed a Server Certificate expiring on
`2026-10-01T00:00:00Z` and an Identity Certificate expiring on `2026-09-01T00:00:00Z`:

```text
serverExpiry   = 2026-10-01T00:00:00Z
identityExpiry = 2026-09-01T00:00:00Z
expiresAt      = 2026-09-01T00:00:00Z
```

On `2026-09-13`, its stored RA status remains `ACTIVE`, but the Identity Certificate has expired.
The AHP completes Server Certificate renewal with a replacement expiring on `2026-12-12T00:00:00Z`.

For either CSR or BYOC, completion commits the replacement and the signed event together.
Until the TL seals it, the badge still serves the activation snapshot. Here the RA is publishing
its first V3 renewal for a registration whose Identity Certificate was recorded as
`X509-DV-CLIENT` in V1. The relevant fields in the new event are shown below.

```json
{
  "eventType": "AGENT_RENEWED",
  "renewalStatus": "SUCCESS",
  "attestations": {
    "serverCerts": [
      {
        "fingerprint": "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "type": "X509-DV-SERVER",
        "notAfter": "2026-10-01T00:00:00Z"
      },
      {
        "fingerprint": "SHA256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "type": "X509-DV-SERVER",
        "notAfter": "2026-12-12T00:00:00Z"
      }
    ],
    "identityCerts": [
      {
        "fingerprint": "SHA256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "type": "X509-DV-CLIENT",
        "notAfter": "2026-09-01T00:00:00Z"
      }
    ]
  },
  "expiresAt": "2026-09-01T00:00:00Z"
}
```

After sealing, the badge includes both server fingerprints and the original expired identity
fingerprint. The stored RA status is still `ACTIVE`, but the badge reports `EXPIRED` and the
status-token endpoint returns HTTP 410. The original activation event remains in the audit history.

The owner can restore service by authorizing a new Identity Certificate or explicitly
retiring the expired identity binding. After retirement the registration can serve on the
Server Certificate and has no ANS caller credential.

## A.6 Shared domain proof and separate certificate roles

An owner validates `example.com` by DNS-01 on December 1 at 12:00 UTC. With the maximum reuse window, that owner can register `support.example.com` and `api.support.example.com` through the same RA before December 31 at 12:00 UTC. A leaf with `DNS:*.example.com` covers the first host only. The second registration needs a certificate that covers its own host.

After December 31 at 12:00 UTC, the owner may still retire the server binding without a fresh challenge. With no server binding, current evidence reports `EXPIRED`. To recover the same registration, the owner completes a fresh domain challenge and authorizes a replacement server leaf. Once the replacement is published, peers can verify it under the original registration identifier.

## A.7 Certificate retirement with no recorded domain-validation method

A versioned registration's last eligible snapshot lists one server leaf and one identity leaf.
Both are still valid. The snapshot includes a TLSA entry and has no recorded domain-validation
method. Each case starts from that snapshot. The RA submits a V3 renewal with
`renewalStatus: SUCCESS`, omits `domainValidation` and leaves the historical TLSA entry out
of `dnsRecordsProvisioned`.

| Submitted change | Expected result at the TL |
| --- | --- |
| Remove the identity leaf and retain the server leaf | Seal. Fresh tokens authorize the server and list no caller certificate. |
| Remove the server leaf and retain the identity leaf | Seal with `expiresAt` equal to the event timestamp. The registration is immediately `EXPIRED` and the token endpoint returns HTTP 410. |
| Keep both leaves unchanged | Reject. Omitting the TLSA entry retires no certificate binding. |
| Add a leaf, replace a leaf, or move a leaf into a role that did not authorize it | Reject. Each change grants a new binding. |
| Remove a leaf and change a retained leaf's expiry, an ANS DNS record or the registered metadata | Reject. Retirement preserves the other recorded facts. |

If the owner removes the server leaf first and the identity leaf in a second renewal,
both arrays in the second snapshot are empty. Its `expiresAt` equals the second event's
timestamp. The registration remains `EXPIRED`.

The TL needs the preceding eligible evidence to determine which bindings were removed. If it
cannot establish that prior state, it rejects the omission. If the prior evidence records a
validation method, the renewal carries it forward.

## A.8 Server issuance disabled

If the owner submits `serverCsrPEM` in place of `serverCertificatePEM` in §A.2, a BYOC-only RA
returns HTTP `422 Unprocessable Content` with `Content-Type: application/json`. The same
V2 `ErrorResponse` applies to a server renewal that requests issuance.

```json
{
  "status": "ERROR",
  "code": "SERVER_CA_DISABLED",
  "message": "This RA does not issue server certificates. Submit serverCertificatePEM instead of serverCsrPEM."
}
```

The rejection creates no registration, pending CSR, renewal, or provider order. The client resubmits
with `serverCertificatePEM` and, when needed, `serverCertificateChainPEM`. The RA still checks domain
control because the certificate alone does not prove that the owner controls the domain.

For standalone `POST /v2/ans/agents/{agentId}/certificates/server`, the request field is `csrPEM`,
and that route cannot accept BYOC. The status and code are the same, but the message directs the client
to submit `serverCertificatePEM` to `POST /v2/ans/agents/{agentId}/certificates/server/renewal`, subject
to that route's lifecycle requirements.
