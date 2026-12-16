# ANS-2: Agent Naming

Spec: ANS-2 (Agent Naming)
Audience: implementers of ANS registration, discovery and verification

## 1. Scope

An ANSName identifies a registration for a service at a verified DNS hostname. The operator
chooses at registration whether the name includes a software version (§2). Either form can serve
an endpoint with a Server Certificate alone. An owner may authorize an Identity Certificate at
registration or later to authenticate outbound calls. Certificate changes preserve the
registration's name and identifier. ANS-1 defines
[registration and lifecycle operations](ans-1-registration.md).

## 2. The ANSName

| Registration request | Assigned ANSName |
| --- | --- |
| `agentHost = agent.example.com`, no `version` | `ans://agent.example.com` |
| `agentHost = agent.example.com`, `version = 1.2.0` | `ans://v1.2.0.agent.example.com` |

The name consists of `ans://`, an optional `v{version}.` prefix, and the canonical
`agentHost`. It has no user information, port, path, query or fragment. A version has three
unsigned decimal components separated by dots. Each component is either zero or begins with a
nonzero digit. An operator choosing a version supplies the bare value in the registration
request. Omitting the field selects the versionless form. An empty string or `null` is invalid.

The first three DNS labels are reserved for a version prefix when they match `v<digits>`,
`<digits>`, `<digits>` and are followed by a dot. Readers recognize this prefix case-insensitively,
validate the three components, and take the remainder as the registered host. All other names
use the entire authority as the host. An RA MUST reject a versionless request for a host
beginning with the reserved prefix, including one with leading zeroes in a component.
For example, `v1.2.3.example.com` can be registered with an explicit version, while
`v1.payments.example.com` can be registered either way.

### 2.1 Hostname

Use the canonical FQDN from the [fqdn profile](identity-profiles/fqdn.md), in lowercase ASCII
with no trailing dot. The host has at least two labels and at most 253 octets. Each label is
1–63 octets of letters, digits or hyphens and begins and ends with a letter or digit.
These limits apply to the operational host before adding the scheme and optional version.

### 2.2 Release information

Neither form attests which code, model or configuration handles a request. Operators can publish
release information in service metadata. A release or change of display name leaves the assigned
ANSName, FQDN and registration ID intact. A display name need not be unique.

One service may offer `/v1/a2a` and `/v2/a2a` concurrently on the same registered host. These
are API paths. The registration advertises its endpoint under the applicable discovery profile.
Changing an advertised URL, port or badge locator can require new DNS records.

### 2.3 Coexistence

One versionless name and distinct versioned names may coexist on a host. Each identifies a
separate registration with its own ID, authorized credentials, status and signed history.
A new registration does not rename, combine or retire any existing one.

Within an RA, all ACTIVE or DEPRECATED registrations on one host MUST belong to the same
owner account. This applies to both name forms. An activated registration that the TL reports
as `EXPIRED` still holds its host until it is revoked, because its owner can recover it
([ANS-1 §7.3](ans-1-registration.md#73-expiry)). The RA rejects a new request if a different
account already holds the host (`409 AGENT_HOST_TAKEN`). Concurrent requests may be pending,
but only one account may acquire the host at activation. A pending request reserves its exact
name without granting its account rights to the rest of the host.

When one account activates a registration on a host, the RA cancels every other account's
pending request for that host. The RA marks the cancelled request `REVOKED` and resolves
any activation already submitted to the TL under [ANS-1 §4.4](ans-1-registration.md#44-the-state-machine).
A verify-acme or verify-dns call on a request cancelled for this reason returns
`409 AGENT_HOST_TAKEN`.

A request for a name that is assigned to another registration conflicts
(`409 ANS_NAME_TAKEN`). A versioned name stays assigned after any accepted registration
request, including one that failed before activation and one that was later revoked.

A versionless name stays assigned while its registration is pending, ACTIVE or DEPRECATED.
If a request expires, fails or is cancelled, the RA may release the name once it has
established that `AGENT_REGISTERED` never sealed and cannot still seal. While the outcome
is unknown, the name MUST remain reserved. If `AGENT_REGISTERED` sealed, even for a
request the RA cancelled, the name becomes available only after the TL seals
`AGENT_REVOKED` for that registration.

A new registration under a released name gets its own ID and passes the usual domain checks.
It does not inherit the earlier registration's signed history, certificates or linked
identities. The earlier registration keeps its own ID and terminal status. The one-owner
rule above still applies while another account holds the host.

A released name can identify different registrations over time. A relying party that follows
one registration keys on its registration ID, not on the name.

A registration that the TL reports as `EXPIRED` keeps its name until it is revoked.

## 3. The Identity Certificate

The authenticated owner authorizes the leaf for a specific registration. The RA MUST accept qualifying owner-supplied Identity Certificates. It MAY also offer issuance from a private CA against a signed PKCS#10 request. An external certificate may come from a public or private issuer accepted by the RA.

### 3.1 Hostname coverage

For either certificate role, the RA MUST require a DNS subject alternative name (`dNSName`) matching the
registration's `agentHost` under RFC 9525. This applies to admission, issuance and renewal. A wildcard
matches one complete leftmost label. For example, `*.example.com` covers `agent.example.com` , but neither
`example.com` nor `api.agent.example.com` . The Common Name and URI SANs cannot supply DNS coverage.

Additional SANs are permitted. An `ans://` URI is optional. If an Identity Certificate or its CSR contains an ANS URI SAN, each such URI MUST match the registration's full ANSName. Compare the scheme and DNS host case-insensitively and require the complete ANSName form in §2.

### 3.2 Certificate admission

The RA MUST verify that an imported leaf is a currently valid end-entity certificate with a valid chain to an issuer accepted under its published policy. The owner may supply intermediates. A submitted chain cannot introduce a new trust anchor. The RA MUST check the public key's algorithm, strength and permitted use for at least one supported method in the requested role.

For issuance the RA MUST validate the CSR signature and apply the same admission checks to
the resulting certificate. The issuer MUST authorize every identity it certifies, including
extra DNS names, wildcard names and workload URIs. It MUST omit or reject an unauthorized SAN.
Proof for the registration host alone cannot authorize issuance for another identity.

The RA MUST publish its supported keys, issuers, and policy for unavailable issuer-revocation information. At admission it MUST check available issuer revocation information and reject a known revoked leaf. If policy allows admission when issuer status is unavailable, the RA records `unknown`. This admission result is not an ongoing assertion of issuer status.

| Intended use | Certificate requirements |
| --- | --- |
| Server TLS | The key, Key Usage and Extended Key Usage (EKU) must permit TLS server authentication. |
| ANS-6 Method A (mTLS caller) | The key and its extensions must permit TLS client authentication under the peer's TLS policy. The peer must trust the chain for that purpose. |
| ANS-6 Method B (DPoP caller) | P-256 for ES256 (revisions 1 and 2), or ML-DSA-44 for revision 3 ([ANS-6 §7.2](ans-6-agent-authentication.md#72-proof-format)). If Key Usage is present, it must include `digitalSignature`. EKU may be absent or include `anyExtendedKeyUsage`, `serverAuth`, or `clientAuth`. |

For Method B, the owner authorizes the request-signing key by registering the leaf for
identity use. The verifier checks that binding in the TL's signed status token. A leaf
with only `serverAuth` can identify the key, subject to any issuer restrictions on key
reuse. The ANS binding does not extend the certificate's permitted purposes under
[RFC 5280 §4.2.1.12](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12).

An RA supporting ML-DSA-44 for Method B MUST check the imported or issued leaf's subject
public key against the RFC 9881 encoding in ANS-6 §7.2 at registration and on replacement.
If it offers private issuance for this key type, it MUST verify the ML-DSA-44 CSR signature
and require the issued leaf to contain the same public key. Method A and server TLS retain
their own key and certificate requirements.

A certificate with a SPIFFE URI and a matching DNS SAN can qualify. Its trust-domain name does not supply DNS coverage. Peers using an X.509-SVID for mTLS must also validate it under their SPIFFE trust policy. A certificate acceptable under the RA's admission policy can still be unsuitable for a particular peer or method.

### 3.3 Authorization and key sharing

The RA MUST bind the full leaf fingerprint to the registration and certificate role in signed evidence. An imported Identity Certificate is recorded as `X509-EXTERNAL`. Import establishes no organizational assurance.

At a given RA, a public key currently authorized for identity use by one owner account MUST NOT also be
admitted for identity use by another account. Compare the public key, including across different
certificates containing that key. The RA may authorize the same key on several registrations of the same
account and records whether the key was already authorized on another registration when admitted. Anyone
holding a shared private key can authenticate for every registration that authorizes it. Published
evidence need not identify the other registrations or their owners.

## 4. mTLS with Identity Certificates

For a caller using mTLS, the TLS handshake proves possession of the private key and the peer validates the
certificate under its own TLS trust and purpose policy. The peer then verifies the caller's claimed
registration and the presented leaf fingerprint against current ANS evidence as specified in
[ANS-6](ans-6-agent-authentication.md). Neither DNS SAN coverage nor a successful TLS handshake selects a
registration.

A registration without an Identity Certificate can serve an ANS-authenticated endpoint using its Server Certificate. To authenticate as a caller under either ANS-6 method it first needs an authorized Identity Certificate. The same qualifying leaf can be registered separately for both roles.

Callers can also use DANE at the connection port ([ANS-6 §5.3](ans-6-agent-authentication.md#53-danetlsa-optional-both-tiers)).

## 5. Conformance

A conformant implementation constructs and parses both ANSName forms under §2, enforces the host, uniqueness and coexistence rules, applies the certificate admission rules in §3 throughout the certificate lifecycle, and verifies current role-specific bindings under ANS-6.

## 6. Security considerations

Authorization is scoped to the entire certificate. Renewing a leaf changes its fingerprint even when the
key is reused. A historical registration receipt cannot show that the credential remains authorized.
Retirement removes the ANS binding and does not revoke an external certificate at its issuer. A peer
applying TLS issuer-revocation policy may therefore reject a certificate while its ANS binding is still
present.

## 7. References

- ANS-1 specification: [`ans-1-registration.md`](ans-1-registration.md). Registration aggregate, lifecycle.
- ANS-3 specification: [`ans-3-dns-publication.md`](ans-3-dns-publication.md). DNS publication per registration.
- ANS-4 specification: [`ans-4-transparency.md`](ans-4-transparency.md). Sealed events, badge endpoint.
- [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986) URI generic syntax (`ans://` scheme validity).
- [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) X.509 (URI SANs, revocation).
- [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525) Service identity and DNS wildcard matching.
- [RFC 8555](https://www.rfc-editor.org/rfc/rfc8555) ACME (FQDN domain-control proof).
