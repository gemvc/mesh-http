# gemvc/mesh-http

Authenticated synchronous HTTP for GEMVC Mesh. PHP `>= 8.2`, `ext-curl`, `ext-openssl`, `gemvc/mesh-contracts` `^0.4`, `gemvc/mesh-identity` `^0.1.2`.

**0.1.0 is a Technical Preview.** Application bytes stay opaque. JSON is not implied. This package is not `gemvc/library` and has no Laravel or Symfony dependency.

| Document | Contents |
|---|---|
| [docs/HTTP.md](docs/HTTP.md) | Binding, response authentication, HTTP vs HTTPS, client choice |
| [docs/RELEASE-0.1.0.md](docs/RELEASE-0.1.0.md) | Technical Preview scope, Docker lab, limitations |
| [docs/QUALIFICATION.md](docs/QUALIFICATION.md) | Destination, TLS, replay, payload notes |
| [docs/BENCHMARK.md](docs/BENCHMARK.md) | Measured local timings |
| [docs/FOOTPRINT.md](docs/FOOTPRINT.md) | Installed size |

Nodes authenticate with RS256 workload proofs from mesh-identity. HMAC Fast Internal Trust is deferred and is not implemented here.

Plain HTTP is allowed only on an explicitly authorized private destination. Authentication is still mandatory. A request proof does not authenticate the response.

There is no production claim for streaming, registry, or distributed replay.

```bash
composer require gemvc/mesh-http:0.1.0
```
