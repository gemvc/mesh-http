# gemvc/mesh-http

Authenticated synchronous HTTP for GEMVC Mesh. PHP `>= 8.2`, `ext-curl`, `ext-openssl`, `gemvc/mesh-contracts` `^0.4.1`, `gemvc/mesh-identity` `^0.1.3`.

**0.2.1** adds optional Profile D user delegation. **0.2.0** remains a Technical Preview for workload-only HTTP. Application bytes stay opaque. JSON is not implied. This package is not `gemvc/library` and has no Laravel or Symfony dependency.

`HttpSynchronousInvoker` accepts the published `ServiceResolver` contract. Local transport policy is a separate lookup. Destination membership is assessed before request bytes are sent. `DestinationTrust` is required. That is a breaking constructor change from 0.1.0.

| Document | Contents |
|---|---|
| [CHANGELOG.md](CHANGELOG.md) | 0.2.0 highlights |
| [docs/MIGRATION-0.2.0.md](docs/MIGRATION-0.2.0.md) | Constructor and trust wiring |
| [docs/RELEASE-0.2.0.md](docs/RELEASE-0.2.0.md) | Technical Preview scope and limitations |
| [docs/HTTP.md](docs/HTTP.md) | Binding, destination trust, HTTP vs HTTPS |
| [docs/DELEGATION.md](docs/DELEGATION.md) | Optional Profile D user delegation |
| [docs/RELEASE-0.2.1.md](docs/RELEASE-0.2.1.md) | Current release notes |
| [docs/RELEASE-0.1.0.md](docs/RELEASE-0.1.0.md) | 0.1.0 notes |
| [docs/QUALIFICATION.md](docs/QUALIFICATION.md) | Destination, TLS, replay, payload notes |
| [docs/BENCHMARK.md](docs/BENCHMARK.md) | Measured local timings |
| [docs/FOOTPRINT.md](docs/FOOTPRINT.md) | Installed size |

Nodes authenticate with RS256 workload proofs from mesh-identity. HMAC Fast Internal Trust is deferred and is not implemented here.

Plain HTTP is allowed only on an explicitly authorized private destination. Authentication is still mandatory. A request proof does not authenticate the response. Response authentication does not retroactively protect transmitted request bytes.

There is no production claim for streaming, registry synchronization, or distributed replay.

```bash
composer require gemvc/mesh-http:0.2.1
```
