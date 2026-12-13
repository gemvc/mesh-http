# gemvc/mesh-http

Authenticated synchronous HTTP for GEMVC Mesh. PHP `>= 8.2`, `ext-curl`, `ext-openssl`, `gemvc/mesh-contracts` `^0.4`, `gemvc/mesh-identity` `^0.1.2`.

This package is not `gemvc/library`. It has no Laravel or Symfony dependency. Application bytes stay opaque. JSON is not implied.

| Document | Contents |
|---|---|
| [docs/HTTP.md](docs/HTTP.md) | Binding, response authentication, HTTP vs HTTPS, client choice |

Nodes authenticate with RS256 workload proofs from mesh-identity. HMAC Fast Internal Trust is deferred and is not implemented here.

Plain HTTP is allowed only on an explicitly authorized private destination. Authentication is still mandatory. A request proof does not authenticate the response.

There is no production claim for streaming, registry, or distributed replay.

Do not publish `0.1.0` until `tests/Integration/TwoNodeSocketHttpTest.php` passes on real sockets with `CurlHttpTransport`.
