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

1. **Domain control.** The RA verifies that the authenticated owner controls the registered
   host under [ANS-1 §4.2](../ans-1-registration.md#42-step-2--verify-acme-domain-control-and-certificate-issuance).
   A DNS-01 or HTTP-01 challenge from a certificate issuer can also establish ANS domain
   control when it is bound to that owner and host.
2. **Certificate binding.** A signed PKCS#10 CSR proves possession of its private key.
   The issuer determines whether it will issue the requested certificate. If the owner
   supplies an existing Server Certificate, the RA validates that leaf and the peer verifies
   possession when the server uses it in TLS. The Identity Certificate, when requested, is
   issued by the RA's private CA under [ANS-2 §3](../ans-2-versioned-naming.md#3-the-identity-certificate).

Once domain control and certificate admission are complete, the registration proceeds to
DNS verification. In a deployment using
ANS-4, the RA reports `ACTIVE` after the TL acknowledges the signed `AGENT_REGISTERED` event
([ANS-1 §4.3](../ans-1-registration.md#43-step-3--verify-dns-activation)).

## 3. Key source and selection

Each admitted certificate identifies one public key. Peers use the key in the presented leaf.

## 4. Seal tier

The FQDN's certificate evidence is sealed on the agent stream at registration. For each
completed Server Certificate renewal or Identity Certificate rotation, `AGENT_RENEWED` carries the
resulting certificate groups in the applicable wire format
([ANS-1 §6.3](../ans-1-registration.md#63-agent_renewed)). Verified Identities linked to the
agent have their own event streams.

## 5. Freshness and monitoring

Use the badge's current certificate snapshot and its `expiresAt` for certificate freshness.
For domain-control freshness, use evidence of the last successful owner validation. An
Identity Certificate rotation can use the recorded method. If the method is missing for the
first V3 snapshot, the RA obtains it under [ANS-1 §4.2.1](../ans-1-registration.md#421-completing-domain-proof-for-a-first-v3-event).
The `AGENT_RENEWED` timestamp alone cannot date a fresh proof. ANS-5 monitors
the served TLS material and DNS state against the sealed attestation.

## 6. Lifecycle specifics

Rotation, renewal, and revocation of the primary anchor are the **agent** lifecycle
([ANS-1 §7](../ans-1-registration.md#7-lifecycle-operations); DNS effects per ANS-3). When the
FQDN lapses (registration revoked), the **who** survives independently: a linked
Verified Identity and its TL history persist, and the owner links the existing identity to a
successor agent (ANS-0 §9, domain-loss continuity).

## 7. Outbound-fetch safety

For DNS-01 the verifier checks the TXT record for the challenged name.

For an HTTP challenge, the owner serves `keyAuthorization` at `httpPath` on the registered
host. If the RA issues its own challenge without `keyAuthorization`, the owner serves the
supplied `token` there instead. ACME HTTP-01 always requires the key authorization defined
in [RFC 8555 §8.3](https://www.rfc-editor.org/rfc/rfc8555#section-8.3).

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
