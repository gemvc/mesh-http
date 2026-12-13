# Changelog

## 0.2.1 — candidate (unpublished)

Additive Profile D user-delegation HTTP adapter. Existing 0.2.0 constructors and Profile W remain compatible. Optional last constructor arguments enable delegation. See `docs/DELEGATION.md`.

## 0.2.0 — Technical Preview

Approved behavioral source: `0f1261a9ab489b287daa1c04600d153f85bf7f88`.

Breaking constructor change relative to 0.1.0. Do not treat this as 0.1.1.

### Added

- `ServiceResolver` dependency inversion on `HttpSynchronousInvoker`
- `DestinationPolicyLookup` (implemented by `StaticServiceCatalog`)
- `LogicalRouteResolver` for HTTP-method-aware resolution
- `DestinationTrust` / `DestinationMembershipLookup` / `DestinationMembershipIndex`
- Pre-transmission destination membership assessment via mesh-identity `MembershipAssessor`

### Changed

- `HttpSynchronousInvoker` requires `DestinationTrust`
- Resolver type is `ServiceResolver`; `StaticServiceResolver` remains compatible
- Local transport policy is separate from service discovery

### Unchanged

- `gemvc/mesh-contracts` `^0.4` (`0.4.0`)
- `gemvc/mesh-identity` `^0.1.2`
- CanonicalBinding v2, response authentication, payload opacity, RS256
- Static routing
- No mesh-registry dependency

Migration: [docs/MIGRATION-0.2.0.md](docs/MIGRATION-0.2.0.md).

## 0.1.0 — Technical Preview

Initial authenticated synchronous HTTP transport. See [docs/RELEASE-0.1.0.md](docs/RELEASE-0.1.0.md).
