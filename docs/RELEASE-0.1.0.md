# mesh-http 0.1.0 — Technical Preview

Approved production source: commit `58839b564fb4a1d7bacaf4a009603e0f8ec6416b`.

This release is a Technical Preview. It is not a production-capacity claim.

## Tested capabilities

- RS256 workload proofs from `gemvc/mesh-identity` 0.1.2
- CanonicalBinding version 2 request binding
- Detached HTTP response authentication (`HttpResponseStatement`)
- `ApplicationPayload` byte preservation (JSON, text, XML, CSV, binary, empty)
- Static routing (`StaticServiceCatalog` / `StaticServiceResolver`)
- Plain HTTP only when `TransportPolicy.allowPlainHttp` is true
- HTTPS with certificate and hostname verification; optional CA file
- Optional destination IP pinning (`allowedPeerAddresses`)
- Authenticated application HTTP 4xx/5xx as `InvocationResponse`, not `TransportException`
- Real GEMVC Apache Docker lab: two microservices (sales, inventory) on a private Docker network

Lab evidence: `/Users/ali/projects/gemvc-mesh-lab` commit `0b09816`. Verdict: real GEMVC Docker integration passed with documented limitations.

GitHub CI on the approved commit: PHP 8.2 and PHP 8.5, `composer validate --strict`, PHPUnit, PHPStan level 9 (run `49132042566`).

## Known limitations

- Distributed replay storage is not implemented. `InMemoryReplayGuard` is process-local.
- Persistent replay protection must be provided for the deployment runtime (for example a file-backed guard on classic SAPIs, or one in-memory guard per long-lived worker).
- Multipart raw-body availability depends on the PHP SAPI. `php://input` is empty for `multipart/form-data` on Apache/mod_php.
- PHP `default_charset` can append `; charset=UTF-8` to `text/*` Content-Type and invalidate authenticated response metadata.
- Framework-specific raw-response emission may be required so JSON wrappers cannot change signed bytes.
- Authentication failures may return unsigned HTTP errors. Those must not be accepted as authenticated downstream responses.
- Plain HTTP provides no confidentiality or TLS server authentication.
- Plain HTTP without destination IP pinning retains DNS-related risks.
- End-user authentication is not implemented.
- Fast Internal Trust (HMAC) remains deferred.
- Benchmark results do not establish production capacity.

## Deferred development

- Reusable GEMVC `ResponseInterface` raw-response integration in `gemvc/library`
- Production replay-storage adapters (shared across workers)

Do not implement those items in this release.
