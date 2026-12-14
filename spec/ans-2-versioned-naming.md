# ANS-2: Agent Naming

Spec: ANS-2 (Agent Naming)
Audience: implementers of ANS registration, discovery and verification

## 1. Scope

An ANSName identifies a registration for a service at a verified DNS hostname. The operator
chooses at registration whether the name includes a software version. Either form can be used
with a Server Certificate alone or with an additional Identity Certificate. ANS-1 defines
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
owner account. This applies to both name forms. The RA rejects a new request if a different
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
`AGENT_REVOKED` for that registration. For a registration activated without a TL under
[ANS-4 §1](ans-4-transparency.md#1-scope), the RA may release the versionless name after
it revokes the registration.

A new registration under a released name gets its own ID and passes the usual domain checks.
It does not inherit the earlier registration's signed history, certificates or linked
identities. The earlier registration keeps its own ID and terminal status. The one-owner
rule above still applies while another account holds the host.

A released name can identify different registrations over time. A relying party that follows
one registration keys on its registration ID, not on the name.

A registration that the TL reports as `EXPIRED` keeps its name until it is revoked.

## 3. The Identity Certificate

When a registrant submits `identityCsrPEM`, the RA's Private CA issues an Identity Certificate. The binding runs through both artifacts:

- **The CSR MUST carry the registration's full ANSName as exactly one `uniformResourceIdentifier` SAN and the registration's `agentHost` as exactly one `dNSName` SAN.** The RA validates both SANs against the registration before signing; a CSR naming any other identifier, omitting either SAN, or carrying more than one entry for either type is rejected.
- **If the CSR sets a Common Name it MUST equal `agentHost`.** The CN is optional.
- **The issued certificate carries exactly one ANSName URI SAN and exactly one `agentHost` DNS SAN**, with `digitalSignature` key usage and the `clientAuth` extended key usage — it is minted as a TLS client certificate — and a CA-configured validity window.
- Server CSRs must include the agent FQDN as a DNS SAN. An ANS URI SAN is not required.

| Property | Value |
| --- | --- |
| Issuer | Private CA operated by the RA |
| SAN type (1) | `uniformResourceIdentifier` |
| SAN value (1) | The full assigned ANSName, in either form, validated against the CSR |
| SAN type (2) | `dNSName` |
| SAN value (2) | `agentHost` (the registered FQDN; exactly one entry, no wildcard) |
| Common Name | Optional; when present it MUST equal `agentHost` |
| Key usage | `digitalSignature`; EKU `clientAuth` |
| Purpose | Identifies the registration during TLS client authentication |

The Identity Certificate requires both a URI SAN (the full ANSName) and a DNS SAN (the registered `agentHost`). Under ANS-6 Method A (mTLS, badge or SCITT evidence), verifiers compare the DNS SAN and, when present, the Common Name against the host named by the URI SAN ([ANS-6 §6.1](ans-6-agent-authentication.md#61-handshake-and-identity-extraction)).

The `ans://` scheme is syntactically valid per RFC 3986 §3.1 and permitted in URI SANs per RFC 5280 §4.2.1.6. CA/B Forum Baseline Requirements prohibit `uniformResourceIdentifier` SANs in publicly trusted server certificates (BR §7.1.2.7.12). A Public CA cannot issue this certificate. Only a Private CA, operating under its own issuance policy, can.
Identity Certificates MUST NOT be brought-your-own (BYOC): a rogue CA could otherwise issue an Identity Certificate for `ans://v1.0.0.payments.example.com`, and the TL would seal it as if the RA had validated it. The registration request accepts no identity-certificate BYOC input — only a CSR.

## 4. mTLS with Identity Certificates

The RA's Private CA issues Identity Certificates that ANS-aware callers and callees present during the mTLS
handshake — the `clientAuth` EKU (§3) is what makes the certificate presentable at the TLS layer. The
handshake authenticates each party's ANSName, and a separate badge check (step 6 of the handshake sequence
below) confirms the registered identity in the TL. The handshake itself runs between agents; ANS components issue
and attest the certificates but are not in the connection path.

### 4.1 Mutual TLS handshake

1. Caller sends `ClientHello`.
2. Server returns Server Certificate plus `CertificateRequest`.
3. Caller presents its Identity Certificate.
4. Server verifies the caller's Identity Certificate against the ANS Private CA's published trust anchor.
5. mTLS tunnel established. The caller knows the server's FQDN; the server knows the caller's ANSName.
6. Caller verifies the server's registered identity via `_ans-badge` TXT record or TL query.

### 4.2 Handshake scenarios across registration shapes

Steps 3 and 4 of the handshake sequence above require the party being authenticated to hold an Identity Certificate. Four scenarios cover the combinations:

- **Identity-bearing callee, identity-bearing caller.** Standard mTLS. Both parties present Identity Certificates and verify the other against the ANS Private CA. The caller verifies the server's fingerprint at step 6 against the sealed badge; the server learns the caller's ANSName.
- **Server-Certificate-only callee, identity-bearing caller.** Steps 3 and 4 run for the caller: the callee verifies the caller's Identity Certificate against the ANS Private CA. The callee authenticates itself via its Server Certificate only; the caller verifies the server's identity at step 6 against the badge sealed for the registration.
- **Identity-bearing callee, Server-Certificate-only caller.** Steps 3 and 4 collapse: the caller has no
  Identity Certificate to present, so step 5 establishes a server-authenticated TLS session rather than mTLS.
  The callee authenticates via its Server and Identity Certificates; the caller is anonymous at the TLS layer
  and MUST authenticate through application-layer means (API key, OAuth, delegation token).
- **Both Server-Certificate-only.** Both parties authenticate via Server Certificates only; the session is server-authenticated TLS with no ANS Identity Certificate on either side. Step 6 (badge or TL verification) still runs on the callee.

Callers can also use DANE at the connection port ([ANS-6 §5.3](ans-6-agent-authentication.md#53-danetlsa-optional-both-tiers)).

The combination a callee presents is fixed at registration ([ANS-1
§7.2](ans-1-registration.md#72-registrations-without-an-identity-certificate)): a registration created
without an Identity CSR cannot add an Identity Certificate later, and an identity-bearing registration rolls
its certificate via rotation without changing the combination. Callers therefore learn a stable
authentication shape from the sealed badge and do not need to re-discover the agent across certificate rolls.

## 5. Conformance

A conformant ANS-2 implementation:

1. Constructs and parses both ANSName forms under §2 and enforces the host, uniqueness and coexistence rules.
2. Validates that an Identity CSR carries exactly one `uniformResourceIdentifier` SAN (the registration's full ANSName) and exactly one `dNSName` SAN (`agentHost`), rejects a CSR that sets a Common Name disagreeing with `agentHost` (the CN is optional), and rejects identity-certificate BYOC input.
3. Issues Identity Certificates that carry exactly one `uniformResourceIdentifier` SAN (the ANSName) and exactly one `dNSName` SAN (`agentHost`), with an optional Common Name equal to `agentHost` when present, and the `clientAuth` EKU.
4. Supports the mTLS handshake semantics for caller-side and callee-side roles across the four authentication shapes named above.

## 6. Security considerations

### 6.1 Identity Certificate forgery

The RA validates the Identity CSR against the assigned ANSName and registered host before issuance.
A verifier checks the presented certificate against the signed evidence for that registration.
Several registrations can share a host, and a hostname match alone cannot select among them.

## 7. References

- ANS-1 specification: [`ans-1-registration.md`](ans-1-registration.md). Registration aggregate, lifecycle.
- ANS-3 specification: [`ans-3-dns-publication.md`](ans-3-dns-publication.md). DNS publication per registration.
- ANS-4 specification: [`ans-4-transparency.md`](ans-4-transparency.md). Sealed events, badge endpoint.
- [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986) URI generic syntax (`ans://` scheme validity).
- [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) X.509 (URI SANs, revocation).
- [RFC 8555](https://www.rfc-editor.org/rfc/rfc8555) ACME (FQDN domain-control proof).
