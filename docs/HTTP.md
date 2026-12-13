# GEMVC Mesh HTTP

Synchronous authenticated HTTP between Mesh nodes. This package is an operational adapter. It depends on `gemvc/mesh-contracts` `^0.4.1` and `gemvc/mesh-identity` `^0.1.3`. Workload-only Profile W matches 0.2.0. Optional Profile D user delegation is documented in [DELEGATION.md](DELEGATION.md).

It does not implement HMAC, Ed25519, streaming, registry, or a general HTTP client for applications.

## HTTP client

`gemvc/http-client` is not used. It has a JSON-oriented body path, integer-only timeouts, optional TLS disable, no 5 MiB response cap, and may inherit proxy environment variables.

`CurlHttpTransport` sends exact bytes, never follows redirects, never disables HTTPS certificate or hostname verification, ignores `HTTP(S)_PROXY`, and rejects bodies above 5 MiB.

## Binding

Request CanonicalBinding domain is `http`. Field order:

1. method
2. destination service id
3. path
4. query-pair count
5. each query name and value, names sorted
6. payload SHA-256
7. `contentType()`
8. content encoding or empty
9. schema ref or empty

Field 9 extends the list in contracts `docs/WIRE.md` so schema references cannot be swapped. Version 1 `RequestBinding` strings are rejected.

## Response authentication

A request workload proof does not authenticate the response. The responder signs `HttpResponseStatement` canonical JSON with the existing detached RS256 signer. Headers:

- `X-Gemvc-Workload-Token` — compact RS256 workload proof
- `X-Gemvc-Response-Document` — statement JSON
- `X-Gemvc-Response-Signature` — detached JWS

Unauthenticated proxy errors are `TransportException`, not `InvocationResponse`.

## HTTP and HTTPS

Both schemes are supported. Plain HTTP is allowed only when the local transport policy sets `allowPlainHttp` for that instance. **Plain HTTP still provides no confidentiality.** A private IP, Docker DNS name, or localhost is not identity.

`TransportPolicy::$allowedPeerAddresses`, when non-empty, pins `CURLOPT_RESOLVE` and rejects a connected `CURLINFO_PRIMARY_IP` outside that list. **IP pinning constrains routing but does not establish cryptographic endpoint identity.** Docker DNS names remain valid when the list is empty.

Redirects are rejected (`CURLOPT_FOLLOWLOCATION` false; 3xx is `TransportException`). `HTTP(S)_PROXY` is ignored. **HTTPS certificate and hostname verification remain necessary when transport confidentiality or server authentication is required.** An isolated CA file may be set as `tlsCaFile`. Discovered Registry metadata cannot disable TLS verification or override local destination restrictions.

## Outbound destination membership

`HttpSynchronousInvoker` resolves through the published `ServiceResolver` contract. Local `DestinationPolicyLookup` is separate from discovery. `StaticServiceCatalog` remains the static policy source.

Before application payload bytes are transmitted, `DestinationTrust` assesses the expected destination with mesh-identity `MembershipAssessor` and locally available membership and revocation observations:

- expected network, service identity, and instance identity
- valid destination membership (not expired)
- revocation status and required observation freshness
- authorized `synchronous_communication`
- trusted local destination routing policy

Missing, expired, revoked, stale, or insufficiently fresh trust information fails closed **before** `HttpRoundTrip::execute`. A still-valid Registry cache does not authorize send.

This check is not authentication of the TCP or TLS peer. **Response authentication does not retroactively protect transmitted request bytes.** `HttpResponseVerifier` remains an independent check of the responder after receive.

## Verification

Loopback unit tests are not the acceptance test. `tests/Integration/TwoNodeSocketHttpTest.php` starts two PHP built-in HTTP processes on ephemeral loopback ports, enrolls independent authority and member keys, and uses production `CurlHttpTransport` over real sockets. Node A invokes Node B; Node B independently invokes Node A. Application `422` bytes stay inside an authenticated response. Temporary PEMs are wiped after the test. `tests/Unit/InvokerBoundaryTest.php` proves destination membership and policy failures do not call the HTTP transport.

## Limits

- Request payload 1 MiB, response payload 5 MiB (contracts).
- Replay protection is process-local (`InMemoryReplayGuard`).
- Streaming and large files are out of scope.
- End-user JWT (`UserAuthenticator`) is not implemented in this package. With optional inbound delegation configured, `user` and `user_and_workload` require a verified user-delegation statement. Without that configuration they still deny.
- DNS rebinding remains a residual risk on authorized plain HTTP **without** `allowedPeerAddresses`. Configure IP pins or use HTTPS. Destinations still come only from local configuration.
- Live replay across PHP built-in server requests needs durable process state; `InMemoryReplayGuard` is one PHP process map.
- PHP SAPI does not expose `php://input` for `multipart/form-data`. `CurlHttpTransport` still sends the exact multipart bytes.

Measured loopback performance: [BENCHMARK.md](BENCHMARK.md). Source sizes: [FOOTPRINT.md](FOOTPRINT.md). Qualification notes: [QUALIFICATION.md](QUALIFICATION.md).
