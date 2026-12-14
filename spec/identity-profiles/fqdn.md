# Identity profile: `fqdn`

Status: DRAFT v1.0
Profile: fqdn (the agent's primary anchor)
Core: [ANS-0: Identity](../ans-0-identity-anchor.md)
Version: 0.2.0
Date: 2026-12-10
Audience: implementers building an ANS-conformant Registration Authority

The `fqdn` profile is the archetype of the proof-of-control gate ([ANS-0 §3](../ans-0-identity-anchor.md#3-the-proof-of-control-gate))
— the one ANS generalizes from. It is **not** a Verified Identity (the who); it is the agent's
mandatory **primary anchor** (the what, [ANS-0 §9](../ans-0-identity-anchor.md#9-the-who-the-what-and-the-fqdn-primary-anchor)),
proven on the agent-registration path, not through the `/v2/ans/identities` API.

## 1. Identifier form, canonicalization, selection

- **Form**: a DNS hostname — the agent's `agentHost` (e.g. `agent.example.com`).
- **Canonicalization**: lowercase; IDNA/punycode A-label form; no trailing dot. ANS-2 constructs the ANSName
  from this host and an optional version. DNS validation always uses the registered `agentHost`.
- **Selection**: not lexical and not a kind a client registers through the identity API. The FQDN
  is established by the agent registration itself (ANS-1). A registration loaded without explicit
  anchor metadata is **FQDN-implicit**: its primary anchor is `agentHost`, proven through this
  profile (ANS-0 §9). FQDN-primacy is policy (`a registration's primary anchor MUST be fqdn`),
  not a structural limit on the gate.

## 2. Control proof — both axes

`fqdn` is the one identity in this version exercising **both** axes of the gate
([ANS-0 §3.1](../ans-0-identity-anchor.md#31-the-two-axes)). The proof is the ACME-based domain
validation and certificate issuance already specified by
[ANS-3 §7 (DNS verification modes)](../ans-3-dns-publication.md#7-dns-verification-modes) and
[ANS-2 §3 (The Identity Certificate)](../ans-2-versioned-naming.md#3-the-identity-certificate);
this profile only states how it maps onto the gate. Checks, in order:

1. **Identifier control (ACME DNS-01).** The registrant provisions the `_acme-challenge.<host>`
   TXT record the ACME order names, and the CA validates control of the FQDN. This is the
   *location challenge* of [ANS-0 §3.3](../ans-0-identity-anchor.md#33-identifier-control-the-location-challenge)
   — the single live instance of an identifier-control round-trip in this version.
2. **Key control (CSR self-signature).** The registrant submits a PKCS#10 CSR; its
   self-signature proves possession of the private key. The CA binds that key to the FQDN by
   issuing the certificate. Key trust derives entirely from the ACME binding — the key arrives in
   the CSR but is trusted only because step 1 proved the domain (ANS-0 §3.2, "the apparent
   exception that proves the rule").

Once both proofs pass, the registration proceeds to DNS verification. In a deployment using
ANS-4, the RA reports `ACTIVE` after the TL acknowledges the signed `AGENT_REGISTERED` event
([ANS-1 §4.3](../ans-1-registration.md#43-step-3--verify-dns-activation)).
The certificate binding supplies the proof for this profile.

## 3. Key source and selection

The authoritative key is the one bound to the FQDN by the issued certificate (the CSR public key
for self-signed/ACME issuance, or the leaf key for BYOC). No `kid` selector applies; there is one
key per certificate.

## 4. Seal tier

The FQDN's certificate evidence is sealed on the agent stream at registration. For each
completed Server Certificate renewal or Identity Certificate rotation, `AGENT_RENEWED` carries the
resulting certificate groups in the applicable wire format
([ANS-1 §6.3](../ans-1-registration.md#63-agent_renewed)). Verified Identities linked to the
agent have their own event streams.

## 5. Freshness and monitoring

Use the badge's current certificate snapshot and its `expiresAt` for certificate freshness.
For domain-control freshness, use evidence of the last domain validation. An Identity Certificate
rotation requires no new domain proof, and a Server Certificate renewal can reuse a prior ACME
authorization. The `AGENT_RENEWED` timestamp alone cannot date a fresh proof. ANS-5 monitors
the served TLS material and DNS state against the sealed attestation.

## 6. Lifecycle specifics

Rotation, renewal, and revocation of the primary anchor are the **agent** lifecycle
([ANS-1 §7](../ans-1-registration.md#7-lifecycle-operations); DNS effects per ANS-3). When the
FQDN lapses (registration revoked), the **who** survives independently: a linked
Verified Identity and its TL history persist, and the owner links the existing identity to a
successor agent (ANS-0 §9, domain-loss continuity).

## 7. Outbound-fetch safety

The verification I/O is DNS (DNS-01) and ACME HTTP to the configured CA, governed by ANS-2's DNS
verifier and the ACME client — not the registrant-steered fetch path of the did fetch profiles.
No `did:web`-style SSRF surface applies.

## 8. Error codes

Failures surface through the registration/verification flows (ANS-1/ANS-2) as RFC 7807 Problem
Details — ACME order failures, DNS-01 validation failures, CSR rejection (`IDENTITY_CSR_NOT_PERMITTED`
when a CSR is supplied on a path that does not permit it), and the certificate-management codes of
ANS-3. This profile defines no `IDENTITY_*`-surface codes of its own.

## 9. Status and requirement

**Requirement: Required.** `fqdn` is the agent's primary anchor (the *what*) — every agent
registration is anchored to one, proven on the ANS-1 path. It is required independent of whether
the RA implements the optional Verified Identity surface ([ANS-0 §12](../ans-0-identity-anchor.md#12-conformance)).

**Status: Active.** This is the original, fully-implemented anchor path; the identity gate
generalizes it. It needs no promotion — the rest of the registry catches up to it.

## 10. Object schemas

For `AGENT_REGISTERED` and `AGENT_RENEWED` attestations, use the agent event schema for
the sealed version ([V2](../../api/tl-response-schema-v2.json), [V3](../../api/tl-response-schema-v3.json)).
V1 retains the singleton and rotation
fields defined in [ANS-1 §6.3](../ans-1-registration.md#63-agent_renewed).
