# ANS-1 worked examples (registration request, AGENT_REGISTERED event, revocation)

Non-normative examples for ANS-1.

Identifier conventions by surface:

- **`agentId`** (RA API, `/v2/ans/agents/{agentId}` and `/v1/agents/{agentId}`): the agent *registration instance* UUID the RA assigns and uses on its management API.
- **`ansId`** (TL event payload): the same registration ID carried inside the sealed agent event.
- **`logId`** (TL envelope, UUIDv7): the *Transparency Log entry* identifier the TL assigns when it seals the event.

TL event payloads below follow the **V3 TL format**: certificates are carried as `identityCerts[]` / `serverCerts[]` arrays of `{fingerprint, type, notAfter}`, and `dnsRecordsProvisioned` is an array of `{name, type, data}` objects.

The owner imports one certificate for both roles. Its DNS SAN covers `support.example.com`,
and it has a P-256 signing key, a `digitalSignature` Key Usage and a `serverAuth` EKU.
It can serve HTTPS and sign Method B proofs. The owner did not request TLS client authentication.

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
      },
      {
        "name": "_443._tcp.support.example.com",
        "type": "TLSA",
        "data": "3 0 1 d2b71bc02f119a61611b77eadc44c23670917ac4f435fe4e1095d4e5209087ea",
        "dnssecVerified": true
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

`dnssecVerified` appears on a provisioned TLSA, SVCB, or
HTTPS record when the verifying resolver returned the DNSSEC Authenticated-Data bit for that record's query;
it is absent otherwise, and TXT records never carry it. `metadataHashes` carries the AHP-declared per-endpoint metadata digests keyed by protocol token,
present only for endpoints that submitted a `metaDataHash`.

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

## A.4 Certificate expiry during overlap

At `2026-11-01T00:00:00Z`, assume a sealed `AGENT_REGISTERED` attestation whose certificate evidence
lists these four currently valid certificates. All expiry dates below mean `00:00:00Z` on that date.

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

The attested `expiresAt` is therefore `2027-01-01T00:00:00Z`. After `2026-12-01T00:00:00Z`, the first
Server Certificate has expired, but the second Server Certificate remains valid and the Identity
Certificate group remains valid beyond it. The Server Certificate group's validity includes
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

The RA accepts the renewal and publishes an `AGENT_RENEWED` snapshot. Its server group now includes the
replacement. The identity group still expires on September 1, so TL readers continue to see `EXPIRED` .
The owner can authorize a new Identity Certificate or explicitly retire the lapsed identity binding. In
the latter case the registration can resume serving on the new Server Certificate but has no ANS caller
credential.

## A.6 Shared domain proof and separate certificate roles

An owner validates `example.com` by DNS-01 on December 1 at 12:00 UTC. With the maximum reuse window, that owner can register `support.example.com` and `api.support.example.com` through the same RA before December 31 at 12:00 UTC. A leaf with `DNS:*.example.com` covers the first host only. The second registration needs a certificate that covers its own host.

After December 31 at 12:00 UTC, the owner may still retire the server binding without a fresh challenge. With no server binding, current evidence reports `EXPIRED`. To recover the same registration, the owner completes a fresh domain challenge and authorizes a replacement server leaf. Once the replacement is published, peers can verify it under the original registration identifier.
