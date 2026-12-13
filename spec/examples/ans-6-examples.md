# ANS-6 worked examples (badge record, receipt, status token, root keys, Method-B exchange)

Non-normative worked examples for ans-6-agent-authentication. Implementers MAY use these as
fixtures or cross-checks. Hosts, UUIDs, keys, and hashes are illustrative.

## A.1 Badge locators for two registrations on one host

An owner keeps an existing versioned registration and registers a second service under a
versionless name. Both use the same host and have independent badge URLs.

```text
_ans-badge.agent.example.com. IN TXT "v=ans-badge1; version=v1.0.0; url=https://transparency-log.example.com/v1/agents/7a4b2e91-83f6-4c12-9d58-bf1e6a3c9d07"
_ans-badge.agent.example.com. IN TXT "v=ans-badge1; url=https://transparency-log.example.com/v1/agents/019be7f3-5720-77c9-9672-adae3394502f"
```

A verifier expecting `ans://agent.example.com` selects the second locator. It verifies the
badge for `019be7f3-5720-77c9-9672-adae3394502f`, including the signed name and the certificate
for the relevant role. If that registration is revoked, the first badge cannot take its place.
A caller that knows only the host can authenticate it when the first badge passes and the
second is unreachable. The caller still cannot tell which registration served the connection.

Both registrations can authorize the same wildcard leaf. A callee configured to accept the
second registration over mTLS fetches its badge, checks the ID
`019be7f3-5720-77c9-9672-adae3394502f` and verifies that its current identity set lists the
actual TLS client leaf. The leaf must cover `agent.example.com` and pass TLS client
authentication. With the SCITT tier, the caller supplies the receipt and token for that ID on
the same connection. Neither path requires a URI SAN.

## A.2 SCITT receipt structure

`GET /v1/agents/{agentId}/receipt` → `application/scitt-receipt+cose`:

```text
COSE_Sign1 [CBOR tag 18]
├── Protected header (CBOR map)
│   ├── 1  (alg):  -7 (ES256)
│   ├── 4  (kid):  h'c9e2f584'          ; SHA-256(SPKI-DER)[0:4], matches /root-keys
│   ├── 395 (vds): 1                     ; RFC9162_SHA256
│   └── 15 (cwt-claims): { 1 (iss): "transparency-log.example.com", 6 (iat): 1787529600 }
├── Unprotected header (CBOR map)                      ; NOT covered by the signature
│   └── 396 (vdp): inclusion proof
│       ├── -1 (tree_size):  15
│       ├── -2 (leaf_index): 8
│       ├── -3 (hash_path):  [ h'de5f12…', h'8a4c09…',    ; 32-byte sibling hashes —
│       │                      h'41c7b3…', h'f08d2a…' ]   ;   exactly 4 for leaf 8 of 15
│       └── -4 (root_hash):  h'98a034…'                   ; advisory — unsigned
├── Payload (attached): JCS-canonicalized sealed leaf bytes (ANS-4 §3 envelope:
│   {payload: {logId, producer: {event, keyId, signature}}, schemaVersion, signature, status})
└── Signature: 64 bytes, ECDSA P-256, IEEE P1363 (R || S)
```

The ES256 signature over the `Signature1` Sig_structure — protected header + payload only —
verifies under the `/root-keys` key whose hash is `c9e2f584`; that is what makes the leaf
trustworthy. Walking `hash_path` from `SHA-256(0x00 || payload)` per RFC 9162 *computes* a root;
the receipt itself never authenticates it (the VDP is unprotected, and `-4` is advisory), so a
verifier wanting tree-head trust compares the computed root against the TL's signed
`GET /checkpoint` note. For `tree_size: 15, leaf_index: 8` the §4.3 walk consumes exactly four
path elements before `sn` reaches zero — a shorter or longer array rejects, which makes the path
length itself a useful fixture check.

## A.3 Status token structure

`GET /v1/agents/{agentId}/status-token` → `application/ans-status-token+cbor`:

```text
COSE_Sign1 [CBOR tag 18]
├── Protected header (CBOR map)
│   ├── 1 (alg): -7 (ES256)
│   ├── 3 (content type): "application/ans-status-token+cbor"
│   └── 4 (kid): h'c9e2f584'
├── Unprotected header: {}
├── Payload (CBOR map, integer keys)
│   ├── 1: "7a4b2e91-83f6-4c12-9d58-bf1e6a3c9d07"        ; agentId
│   ├── 2: "ACTIVE"                                       ; status
│   ├── 3: 1787529600                                     ; iat
│   ├── 4: 1787533200                                     ; exp (iat + 1h)
│   ├── 5: "ans://v1.0.0.agent.example.com"               ; ansName
│   ├── 6: [ {1: "SHA256:aebd…", 2: "X509-OV-CLIENT"},     ; validIdentityCerts
│   │        {1: "SHA256:9e2c…", 2: "X509-EXTERNAL"} ]     ;   replacement during overlap
│   ├── 7: [ {1: "SHA256:e7b6…", 2: "X509-DV-SERVER"} ]    ; validServerCerts
│   └── 8: { "A2A": "SHA256:3b4f2c1a…" }                  ; metadataHashes
└── Signature: 64 bytes, ECDSA P-256, IEEE P1363
```

The fingerprints above are abbreviated. A log writes the full 64 hex digits after `SHA256:`.
This token was issued after the rotation sealed. Either certificate listed at key 6 can
authenticate the caller while that certificate is valid. The certificate listed only at
key 7 can authenticate the server.

## A.4 Root-keys line

`GET /root-keys` returns newline-delimited C2SP-format keys:

```text
transparency-log.example.com+c9e2f584+AjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABJiE0eriKUOYbYrXerJlCJv6TZGEglLkPOHo+bEieNtPsL2FjuXfRCZbYF3RCwqF/99iDVxIUHJWTcW3KXqbiCU=
```

`c9e2f584` is the hex first-4-bytes of SHA-256 over the SPKI DER (the base64 part, after
stripping the leading C2SP key-type octet `0x02`), and is the `kid` (label 4) receipts and status
tokens carry. A parser recomputes the hash and rejects the line on disagreement.

## A.5 Method-B exchange (DPoP + SCITT headers)

The caller `ans://v1.0.0.agent.example.com` and the callee have selected Method B revision 2.
The caller presents the receipt and token from A.2 and A.3 and invokes `POST /api/task` on `payments.example.com`, presenting a DPoP-bound OAuth
access token:

```http
POST /api/task HTTP/1.1
Host: payments.example.com
Authorization: DPoP eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCJ9…
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7…
X-SCITT-Receipt: 0oRYS6MBJgRE…                (std base64 of A.2's COSE bytes)
X-ANS-Status-Token: 0oRYPqMBJgNY…             (std base64 of A.3's COSE bytes)
Content-Type: application/json
Content-Length: 46

{"task":"reconcile-ledger","amount":"1000.00"}
```

The body is exactly the 46 UTF-8 octets shown, with no trailing newline.

The `DPoP` value is a compact JWS. Decoded JOSE header — exactly four parameters, nothing else:

```json
{
  "typ": "dpop+jwt",
  "alg": "ES256",
  "jwk": {
    "kty": "EC",
    "crv": "P-256",
    "x": "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
    "y": "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA"
  },
  "x5c": ["MIIB0zCCAXqgAwIBAgIUY…"]
}
```

Here `x5c[0]` is the imported Identity Certificate in A.3. It carries
`DNS:agent.example.com` and no ANS URI. Its key matches the P-256 `jwk`, and its full-leaf
fingerprint appears in the status token's identity list.

Decoded payload:

```json
{
  "htm": "POST",
  "htu": "https://payments.example.com/api/task",
  "iat": 1787529605,
  "jti": "4b6ff43ff44e3f65a4f8f3aad4b6f0e2",
  "ath": "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo",
  "ans_profile": 2,
  "ans_agent_id": "7a4b2e91-83f6-4c12-9d58-bf1e6a3c9d07",
  "ans_status_digest": "XscbYY6jNFDSbF8cjsSD_KxZ9G9-VmtHFtSqe1eLyFY",
  "ans_content_digest": "wT8MhptL9zBd-WXZkYTjY7AHo1vNNfPYZzVifJEzPJc"
}
```

`htu` is the normalized target (lowercased scheme/host, default port dropped, no query or
fragment); `ath` is `base64url(SHA-256(access token))` and is present only because the request
carries `Authorization: DPoP`; `ans_content_digest` is `base64url(SHA-256(content))` over the
46 body octets shown (§7.13).

`ans_agent_id` names the registration in A.3. The signer computes `ans_status_digest` from the
complete binary COSE token before encoding it for the HTTP header. The headers and token digest
above are illustrative. If the caller refreshes its token, it signs a new proof for the new
token bytes. Substituting the second registration's token from A.1 fails both the ID and digest
checks, even when its identity list includes this same leaf.

The response carries the callee's own artifacts, which the caller verifies against the TLS Server
Certificate it captured in the handshake:

```http
HTTP/1.1 200 OK
X-SCITT-Receipt: 0oRYS6MBJgRE…
X-ANS-Status-Token: 0oRYPqMBJgNY…
Content-Type: application/json
```

## A.6 Negative example: spoofed `Host` against a misconfigured callee

The §7.7 authority requirement, shown failing. A callee at `api.other.example` sits behind a
TLS-terminating proxy, derives the `htu` comparison URL from the request's own `Host` header, and
configures no trusted-authority allowlist. An attacker who captured the A.5 request — the proof
(minted for a call to `payments.example.com`), the access token, and the public receipt and
status token — replays it with a spoofed `Host`:

```http
POST /api/task HTTP/1.1
Host: payments.example.com        <- client-controlled; this server is api.other.example
Authorization: DPoP eyJhbGciOiJFUzI1NiIs…   <- access token, captured together with the proof
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIs…   <- captured proof, htu = https://payments.example.com/api/task
X-SCITT-Receipt: 0oRYS6MBJgRE…
X-ANS-Status-Token: 0oRYPqMBJgNY…
Content-Type: application/json
Content-Length: 46

{"task":"reconcile-ledger","amount":"1000.00"}
```

The misconfigured callee reconstructs `https://payments.example.com/api/task` from `Host`, the
`htu` comparison passes, and every other check passes: the artifacts are genuine, the captured
`Authorization` header satisfies the §7.8 `ath` binding in both directions (and `cnf.jkt` matches
— this is the original proof, not a re-mint), the unchanged 46-byte body satisfies
`ans_content_digest`, and the proof's `jti` was never seen *here* — single-use is enforced per
callee. A request the caller never made to this service authenticates as that caller within the
`iat` window.

The same request against a conformant configuration fails before any proof verification: a
trusted-authority allowlist containing `api.other.example` rejects the claimed authority
outright, and an externally configured URL makes the comparison
`htu ≠ https://api.other.example/api/task`.

## A.7 Content binding: empty requests and tampering

A request without content, including a `POST` with `Content-Length: 0`, still carries
`ans_content_digest`. Its value is:

```text
47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU
```

This is `base64url(SHA-256(b""))`, without padding. The body and digest in A.5 and this
empty-content value are computed fixtures. Assuming the other authentication checks pass:

| Signed content | Received content | Digest-check result |
| --- | --- | --- |
| A.5's 46 octets | The same 46 octets | Pass |
| A.5's 46 octets | `amount` changed to `"9000.00"` | Reject — digest mismatch |
| A.5's 46 octets | Empty | Reject — content removed |
| Empty | Empty | Pass — empty-content digest |
| Empty | A.5's 46 octets | Reject — content added |
| Any, with the digest claim omitted | Any | Reject — missing required claim |
| A.5's 46 octets | The same content carried with chunked transfer coding | Pass — chunk framing is excluded from the digest |

## A.8 Revision 3 through a gateway

The [signed request](ans-6-revision-3.json) includes the HTTP field values, body, test clock,
trusted TL key and expected result. The caller sends a `POST` to
`https://payments.example.com/api/task`. Its imported ML-DSA-44 Identity Certificate has a
P-256 issuer, a matching DNS SAN and no ANS URI. The ES256 receipt seals a V3 registration
event. The ES256 status token lists the leaf's full-DER fingerprint. The proof signs the
registration ID, the digest of those exact token bytes and the request content digest.
At `verificationTime` with revision 3 enabled, the first request succeeds and replay fails.

| Item | Octets in this request |
| --- | ---: |
| DER Identity Certificate | 1,642 |
| `DPoP` field value | 9,039 |
| `X-SCITT-Receipt` field value | 2,364 |
| `X-ANS-Status-Token` field value | 532 |
| HTTP/1.1 header section, including field names, separators and terminating CRLF | 12,066 |

Apache HTTP Server 2.4.67 returned HTTP 400 at its default field limit before this request
reached the upstream. With `LimitRequestFieldSize 16400`, the same TLS proxy forwarded the
fields intact, the verifier accepted the request, and replay returned HTTP 401. Repeating
the test with an ML-DSA-44 issuer produced a 3,995-octet leaf and a 13,220-octet proof,
with the same results. In both cases the protected header includes the public key twice,
once in `jwk.pub` and once in the certificate.

The [nginx core module](https://nginx.org/en/docs/http/ngx_http_core_module.html#large_client_header_buffers)
documents a default of `large_client_header_buffers 4 8k`. A single request header field must
fit in one buffer or nginx returns HTTP 400. Check both per-field and total header limits at
every hop with representative certificates, receipt paths and OAuth tokens.

## A.9 Selecting a revision from sealed metadata

The callee's `HTTP-API` endpoint publishes these UTF-8 bytes with no trailing newline.

```json
{"ans_dpop":{"htu":"https://payments.example.com/api/task","revisions":[2,3]}}
```

The caller verifies that the callee's status token carries
`metadataHashes["HTTP-API"] = "SHA256:d25c7164783eec9044acc4cd0be547eeee6d1691bc92ec1d5ddb59fca2fb3944"`.
After the registration, protocol, target and TLS checks in §7.12, a caller permitting both
revisions selects 3. Removing `3` changes the digest and stops selection from that document.
The caller's own status token in A.8 authorizes the leaf signing the request.
