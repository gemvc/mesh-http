# mesh-http 0.2.0 — Technical Preview

Approved production `src/` : `0f1261a9ab489b287daa1c04600d153f85bf7f88`.

This release is a Technical Preview. It is not a production-capacity claim.

## Highlights

- Dependency inversion: `HttpSynchronousInvoker` takes `ServiceResolver`
- Pre-transmission destination membership verification (`DestinationTrust`)
- Local `DestinationPolicyLookup` separate from discovery
- Dynamic discovery can inject a `ServiceResolver` without a mesh-registry dependency
- Request workload proofs and detached response authentication remain mandatory

## Dependencies

- PHP `>= 8.2`, `ext-curl`, `ext-openssl`
- `gemvc/mesh-contracts` `^0.4`
- `gemvc/mesh-identity` `^0.1.2`

No path repositories. No `dev-main` production requires. No mesh-registry require.

## Remaining limitations

- Destination membership information must be supplied through trusted local mechanisms (`DestinationMembershipLookup` + `MembershipDirectory`). There is no find-by-instance on the published identity directory.
- Plain HTTP provides no confidentiality.
- IP pinning constrains routing; it is not cryptographic endpoint authentication.
- HTTPS certificate and hostname verification remain necessary when confidentiality or server authentication is required.
- Distributed replay storage is not implemented.
- Fast Internal Trust (HMAC) remains deferred.
- Registry synchronization is not implemented (this package is not a Registry).
- Runtime-specific raw-body (`php://input` / `multipart/form-data`) and response-emission limitations from 0.1.0 still apply.
- End-user authentication is not implemented.

Migration: [MIGRATION-0.2.0.md](MIGRATION-0.2.0.md).
