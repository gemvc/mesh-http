# GEMVC Mesh HTTP

Synchronous authenticated HTTP between Mesh nodes. This package is an operational adapter. It depends on `gemvc/mesh-contracts` `^0.4` and `gemvc/mesh-identity` `^0.1.2`.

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

Both schemes are supported. Plain HTTP is allowed only when the local transport policy sets `allowPlainHttp` for that instance. Plain HTTP has no confidentiality and no TLS server authentication. A private IP, Docker DNS name, or localhost is not identity.

## Limits

- Request payload 1 MiB, response payload 5 MiB (contracts).
- Replay protection is process-local (`InMemoryReplayGuard`).
- Streaming and large files are out of scope.
- End-user authentication (`UserAuthenticator`) is not implemented. `user` and `user_and_workload` endpoints deny.
- DNS rebinding remains a residual risk on plain HTTP; destinations still come only from local configuration.
