# ANS-4 worked examples (sealed envelope, TL badge response, revocation event, producer key registration)

These examples show a V3 agent entry, its badge, and a later revocation. See the [ANS-1 registration example](ans-1-examples.md) for a complete activation event.

## A.1 Sealed envelope and append response

The TL wraps the RA's producer-signed event in a sealed envelope — the record whose JCS-canonical
bytes form the Merkle leaf (`SHA-256(0x00 ‖ JCS(envelope))`, [ANS-4 §3](../ans-4-transparency.md#3-cryptographic-standards)):

```json
{
  "payload": {
    "logId": "550e8400-e29b-41d4-a716-446655440000",
    "producer": {
      "event": "...the inner event the RA submitted (see ANS-1 A.1)...",
      "keyId": "id-B",
      "signature": "eyJhbGciOiJFUzI1NiJ9..."
    }
  },
  "schemaVersion": "V3",
  "signature": "eyJhbGciOiJFUzI1NiIsImtpZCI6InRsLXNpZ24ifQ...",
  "status": "SEALED"
}
```

`logId` is the TL-assigned entry identifier (UUIDv7). The outer `signature` is the TL's
attestation, a detached JWS over the JCS-canonical `payload`; it is populated **before** the leaf
hash is computed, so the leaf covers the attested envelope.

The append response returns the Merkle position directly so a producer can fetch a receipt
without a second lookup:

```json
{
  "logId": "550e8400-e29b-41d4-a716-446655440000",
  "success": true,
  "leafIndex": 1234567,
  "leafHashHex": "9f3a...c2b",
  "duplicate": false,
  "treeSize": 1234568
}
```

`duplicate: true` marks a content-hash dedup hit — a byte-identical retry landed on the existing
leaf rather than appending a new one.

## A.2 TL badge response

`GET /v1/agents/{agentId}` returns the sealed event, the TL's signature, and a Merkle inclusion proof:

```json
{
  "schemaVersion": "V3",
  "status": "ACTIVE",
  "merkleProof": {
    "leafIndex": 1234567,
    "treeSize": 9876543,
    "leafHash": "abc123def456...",
    "rootHash": "Y3VycmVudDEyMzRhYmNkZWY=",
    "path": ["3vT2c4q7...", "EjRWeJq8z..."],
    "treeVersion": 1
  },
  "payload": {
    "logId": "550e8400-e29b-41d4-a716-446655440000",
    "producer": {
      "event": "...same as ANS-1 A.1 (V3 event)...",
      "keyId": "id-B",
      "signature": "eyJhbGciOiJFUzI1NiJ9..."
    }
  },
  "signature": "eyJhbGciOiJFUzI1NiIsImtpZCI6InRsLXNpZ24ifQ..."
}
```

| Field | Contents |
| --- | --- |
| `schemaVersion` | `V3` |
| `status` | Computed at query time, not stored in the sealed event: `ACTIVE`, `DEPRECATED`, `REVOKED`, `EXPIRED`, `WARNING` (certificate approaching expiry), or `UNKNOWN` |
| `merkleProof` | Inclusion proof. `leafHash` is hex of the RFC 6962 leaf hash; `rootHash` and each `path` entry are standard base64. `treeVersion` is `1`, reserved to roll forward on breaking tree changes |
| `payload.logId` | TL entry identifier (UUIDv7) |
| `payload.producer.event` | The inner event the RA submitted (identifier field `ansId`) |
| `payload.producer.keyId` | RA producer key identifier |
| `payload.producer.signature` | RA's detached JWS over the inner event, retained for forensic purposes |
| `signature` | TL's detached JWS attestation over the JCS-canonical `payload` |

`merkleProof.path` holds log₂(`treeSize`) hashes (about 30 for a billion events, under 1KB).
The badge proves inclusion of the selected event. The COSE receipt at `GET /v1/agents/{agentId}/receipt`
proves inclusion of the latest sealed event. If the latest event is a historical `FAILED` renewal,
the receipt proves that renewal while the badge proves the preceding eligible event. Verify each
proof against its own leaf and checkpoint ([ANS-4 §5.2](../ans-4-transparency.md#52-receipts-status-tokens-checkpoints)).

## A.3 Revocation event — V3 TL format

```json
{
  "ansId": "550e8400-e29b-41d4-a716-446655440000",
  "ansName": "ans://support.example.com",
  "eventType": "AGENT_REVOKED",
  "agent": {
    "host": "support.example.com",
    "name": "Acme Support Agent"
  },
  "revocationReasonCode": "CESSATION_OF_OPERATION",
  "revokedAt": "2025-11-20T14:00:00Z",
  "issuedAt": "2025-11-20T14:00:00Z",
  "raId": "id-A",
  "timestamp": "2025-11-20T14:00:00Z"
}
```

The event identifies the registration by `ansId` and records the time and reason for
revocation. It can omit `attestations` in either V2 or V3.

## A.4 Producer key registration

The TL producer-key admin API (`POST /internal/v1/producer-keys`, admin-gated) uses `snake_case` DTOs.

| Field | Description |
| --- | --- |
| `key_id` | Unique key identifier, chosen by the operator |
| `public_key_pem` | PEM-wrapped SPKI public key |
| `algorithm` | Signing algorithm (`ES256`) |
| `ra_id` | Runtime identifier of the RA instance that will use this key |
| `valid_from` | Start of validity period (required; must precede `expires_at`) |
| `expires_at` | End of validity period (required) |

The TL returns the `key_id`, `status`, and a `fingerprint` of the registered key. A duplicate `key_id` is rejected (409).

Suppose instance `id-A` signs an activation and a replacement instance `id-B` later signs
a renewal for the same registration. After enrolling `id-B` and its key, the TL verifies
the renewal with that key and applies the renewal rules to the existing registration.
It rejects a submission whose protected `raid` names `id-B` but whose body names `id-A`.

## A.5 A registration's first V3 event

A V2 registration has complete certificate records, but the RA cannot establish which
domain-validation method was used at activation. Its owner rotates an Identity Certificate
under [ANS-1 §7](../ans-1-registration.md#7-lifecycle-operations), which permits that
operation without a new domain check. The RA signs the successful renewal in V2 with
the complete certificate sets and omits the unrecorded method. The TL can seal it.

At the next Server Certificate renewal the owner completes a DNS-01 challenge. The RA now
has the evidence for a V3 renewal and records `ACME-DNS-01`. Once that event seals, the
badge serves it under the same registration ID. The TL rejects a new V2 event for that
registration, but an exact retry of the earlier V2 renewal returns its original log entry.

If the DNS challenge fails, no renewal seals. The existing evidence remains subject to
its original expiry. If the owner revokes instead, the TL can seal a V3 revocation even
though the original validation method is unknown and a renewal is still pending.

A registration accepted before adoption might still be awaiting activation. If its V2
activation was already signed and the acknowledgement was lost, the RA retries those bytes
on the V2 route. If no activation event was signed and the RA has all of the evidence V3
requires, it publishes the activation in V3.
