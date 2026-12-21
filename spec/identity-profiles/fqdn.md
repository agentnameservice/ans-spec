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
  from this host and an optional version.
- **Selection**: ANS-1 establishes the FQDN when registering the agent. If a registration has no explicit anchor metadata, its primary anchor is its registered `agentHost`.

## 2. Control proof

The RA establishes the authenticated owner's control of the registered FQDN under
[ANS-1 §4.2.1](../ans-1-registration.md#421-reusing-domain-proof). DNS-01 covers the validated
domain and its descendants. Outbound-only registrations require this method. A service can
also use HTTP-01 for the exact host. Proof belongs to the owner at that RA and has a reuse
window of at most 30 days. A certificate or CSR alone cannot establish this proof.

## 3. Credential authorization

Each submitted or issued certificate must cover the registered FQDN in a DNS SAN and satisfy [ANS-2 §3](../ans-2-versioned-naming.md#3-the-identity-certificate). A CSR signature proves possession for issuance. An authenticated owner may instead authorize an externally issued leaf whose private key is held by another party. The key holder demonstrates possession when using the credential under ANS-6.

## 4. Seal tier

The RA reports `ACTIVE` only after the TL acknowledges sealing the signed
`AGENT_REGISTERED` event ([ANS-1 §4.3](../ans-1-registration.md#43-step-3--verify-dns-activation)).
Later credential changes publish the resulting certificate sets on the same agent stream
([ANS-1 §6.3](../ans-1-registration.md#63-agent_renewed)). Verified Identities linked to
the registration have their own event streams.

## 5. Freshness and monitoring

Domain proof is checked when accepting a registration, credential addition or ordinary update.
Expiry of its reuse window leaves existing credentials, discovery and authentication undisturbed.
Each certificate and the registration's status evidence keep their own validity limits. ANS-5
checks the log and DNS for every registration and probes endpoint TLS only for services.

## 6. Lifecycle specifics

Credential changes and registration revocation follow [ANS-1 §7](../ans-1-registration.md#7-lifecycle-operations). A linked Verified Identity and its history survive revocation of the agent registration. Its owner may link it to a successor under ANS-0 §9.

## 7. Outbound-fetch safety

The RA validates only the challenge issued for the authorized account, DNS name and method.
For DNS-01 it checks the TXT record for the challenged name.

For an HTTP challenge, the owner serves `keyAuthorization` at `httpPath` on the registered
host. If the RA issues its own challenge without `keyAuthorization`, the owner serves the
supplied `token` there instead. ACME HTTP-01 always requires the key authorization defined
in [RFC 8555 §8.3](https://www.rfc-editor.org/rfc/rfc8555#section-8.3).

## 8. Error codes

The management response gives the owner the validation steps needed for a pending registration or an update requiring fresh proof. Certificate admission failures are reported through the corresponding certificate operation. See the [RA management API](../../api/api-spec-v2.yaml).

## 9. Status and requirement

This profile is required for every agent registration, including at RAs that do not offer the optional Verified Identity operations. [ANS-0 §12](../ans-0-identity-anchor.md#12-conformance)

## 10. Object schemas

For `AGENT_REGISTERED` and `AGENT_RENEWED` attestations, use the agent event schema for
the sealed version ([V2](../../api/tl-response-schema-v2.json), [V3](../../api/tl-response-schema-v3.json)).
V1 retains the singleton and rotation
fields defined in [ANS-1 §6.3](../ans-1-registration.md#63-agent_renewed).
