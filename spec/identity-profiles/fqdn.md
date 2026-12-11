# Identity profile: `fqdn`

Status: DRAFT v1.0
Profile: fqdn (the agent's primary anchor)
Core: [ANS-0: Identity](../ans-0-identity-anchor.md)
Version: 0.2.0
Date: 2026-12-10
Audience: implementers building an ANS-conformant Registration Authority

Every registration has an FQDN primary anchor. The owner establishes control through the agent registration operations in ANS-1. Verified Identities use a separate API under [ANS-0 §9](../ans-0-identity-anchor.md#9-the-who-the-what-and-the-fqdn-primary-anchor).

## 1. Identifier form, canonicalization, selection

- **Form**: a DNS hostname — the agent's `agentHost` (e.g. `agent.example.com`).
- **Canonicalization**: lowercase; IDNA/punycode A-label form; no trailing dot. ANS-2 constructs the ANSName
  from this host and an optional version. DNS validation always uses the registered `agentHost`.
- **Selection**: ANS-1 establishes the FQDN when registering the agent. If a registration has no explicit anchor metadata, its primary anchor is its registered `agentHost`.

## 2. Control proof

The RA establishes the authenticated owner's control of the registered FQDN under [ANS-1 §4.2.1](../ans-1-registration.md#421-reusing-domain-proof). DNS-01 covers the validated domain and its descendants. HTTP-01 covers the exact host. Proof belongs to the owner at that RA and has a reuse window of at most 30 days. A certificate or CSR alone cannot establish this proof.

## 3. Credential authorization

Each submitted or issued certificate must cover the registered FQDN in a DNS SAN and satisfy [ANS-2 §3](../ans-2-versioned-naming.md#3-the-identity-certificate). A CSR signature proves possession for issuance. An authenticated owner may instead authorize an externally issued leaf whose private key is held by another party. The key holder demonstrates possession when using the credential under ANS-6.

## 4. Seal tier

n/a as an identity seal — `fqdn` seals through the **agent** event family
([ANS-1 §6](../ans-1-registration.md#6-event-set)): the authorized identity/server certificates are
carried in the `AGENT_REGISTERED`/`AGENT_RENEWED` attestations (`identityCerts[]`,
`serverCerts[]`) and the provisioned records in `dnsRecordsProvisioned[]`. The FQDN is never
sealed as an `IDENTITY_*` event and never appears on the identity read surface.

## 5. Freshness and monitoring

Domain proof is checked when accepting a registration, credential addition or ordinary update. Expiry of its reuse window leaves existing credentials, discovery and authentication undisturbed. Each certificate and the registration's status evidence keep their own validity limits. ANS-5 monitors the served TLS material and DNS state against signed evidence.

## 6. Lifecycle specifics

Credential changes and registration revocation follow [ANS-1 §7](../ans-1-registration.md#7-lifecycle-operations). A linked Verified Identity and its history survive revocation of the agent registration. Its owner may link it to a successor under ANS-0 §9.

## 7. Outbound-fetch safety

The RA validates only the challenge issued for the authorized account, DNS name and method. HTTP-01 follows RFC 8555 and applies only to the challenged host.

## 8. Error codes

The management response gives the owner the validation steps needed for a pending registration or an update requiring fresh proof. Certificate admission failures are reported through the corresponding certificate operation. See the [RA management API](../../api/api-spec-v2.yaml).

## 9. Status and requirement

This profile is required for every agent registration, including at RAs that do not offer the optional Verified Identity operations. [ANS-0 §12](../ans-0-identity-anchor.md#12-conformance)

## 10. Object schemas

`fqdn` seals no `IDENTITY_*` event and has no Verified-Identity object (the *what*, not the *who*).
Its sealed object is the agent's **`AGENT_REGISTERED` attestation** — `identityCerts[]`,
`serverCerts[]`, `dnsRecordsProvisioned[]` — documented in
[ANS-1 §6.1](../ans-1-registration.md#61-agent_registered). The identity-event conformance schema
[`api/identity-event-schema-v2.json`](../../api/identity-event-schema-v2.json) does **not** apply
to the primary anchor; the agent event schema governs it.
