# HTTP user delegation (0.2.1 candidate)

Profile D is an additive HTTP adapter over unpublished mesh-identity 0.1.3. Grant and statement cryptography stay in mesh-identity. This package does not verify RS256 itself.

Workload-only Profile W is unchanged: domain `http`, the same field sequence as 0.2.0 (`HttpRequestBinding::fields`, length 8 + 2×query pairs), the same digest, `WorkloadProof` wire form, and `allowPlainHttp` policy. Profile W does not compute Profile D.

## Wire

| Header | Value | Limit |
|---|---|---|
| `X-Gemvc-Workload-Token` | Compact RS256 JWS (`gemvc-workload-rs256`) | 8192 bytes |
| `X-Gemvc-Delegator-Grant` | BASE64URL of `DelegatorGrant::canonicalJson()` (no padding) | 16384 bytes |
| `X-Gemvc-Delegator-Grant-Signature` | Detached JWS `header..signature` (issuer RS256) | 4096 bytes |
| `X-Gemvc-User-Delegation` | Compact RS256 JWS (`gemvc-user-delegation-rs256`) | 8192 bytes |

Response headers are unchanged (`X-Gemvc-Response-Document`, `X-Gemvc-Response-Signature`). Response `bnd` is the workload proof binding (Profile W or Profile D).

CR/LF, empty values, duplicates, and partial delegation sets are rejected. `X-User-Id`, `X-User-Role`, `X-Tenant-Id`, and `X-Forwarded-User` are never authentication. Security headers are stripped from application `HeaderMap` and must not be logged.

## Binding

- Statement `bnd`: Profile W of the reconstructed HTTP fields.
- Workload proof `bnd`: Profile D = domain `http-delegation` + those fields + SHA-256(grant canonical JSON) + SHA-256(statement canonical JSON).

## Outbound (`invokeDelegated`)

1. Resolve destination and operation.
2. Destination membership/trust (`DestinationTrust`).
3. HTTPS unless `OutboundDelegationSupport::$allowPlainHttpDelegation` (default false; no confidentiality).
4. Profile W.
5. Issue statement with `Rs256UserDelegationIssuer` (grant already issuer-signed).
6. Profile D.
7. Workload proof bound to Profile D.
8. Send token + grant + statement. No user bearer.

`invoke()` never sends Profile D. A user/delegated `InvocationRequest::$subject` on `invoke()` is rejected so the call cannot silently become workload-only.

## Inbound

1. Unique security headers and size limits.
2. All-or-nothing delegation headers. Partial material fails closed; it is not Profile W.
3. Reconstruct fields; Profile W; if delegated, Profile D.
4. Existing workload authenticator with that binding.
5. mesh-identity grant + statement verification (revocation, membership, actor, dest/op/network/tenant/scope/TTL/hop 0, statement replay).
6. Endpoint `AuthorizationPolicy`. User and user-and-workload require `VerifiedUserDelegation` permissions (not roles). Workload-only requests cannot satisfy user endpoints.
7. Invalid delegation never falls back to workload-only, even on workload endpoints.

Workload replay and statement replay are independent process-local maps. A captured statement attached to a new workload proof is rejected. Failed verification after workload accept consumes the workload nonce; retries need fresh artifacts. This is not exactly-once business execution.

## Measured sizes (lab, not production throughput)

Real Docker HTTPS GEMVC lab (sales → inventory, 2026-12-13): workload-only round-trip about 39 ms; delegated user-only similar order (see lab `reports/delegation-https.json`). Loopback unit timing: workload-only ~1.5 ms, delegated ~2.3 ms (8 rounds, hrtime).

Complete request security header size including detached grant signature and HTTP header framing (name + `: ` + CRLF), one captured delegated call:

| Header | Value bytes |
|---|---|
| `X-Gemvc-Workload-Token` | 890 |
| `X-Gemvc-Delegator-Grant` | 1243 |
| `X-Gemvc-Delegator-Grant-Signature` | 462 |
| `X-Gemvc-User-Delegation` | 1124 |
| **Four headers, values + framing** | **3836** |

These are not production throughput claims.

## HTTPS

Profile D requires HTTPS by default. `TransportPolicy::$allowPlainHttp` does not authorize Profile D. Inbound HTTPS is the TLS connection or an explicit `InboundTransportContext` trusted-proxy boundary (`trustedProxy` + `proxyTlsTerminated`). `X-Forwarded-Proto` is not read; it is rejected unless that trusted-proxy flag is set.

## Replay and restart (grant revoke)

Identity `Rs256GrantRevocationDirectory` is process-local. After restart, grant verification is unavailable until the latest signed set is loaded. Older sets cannot replace newer `observed_at`.
