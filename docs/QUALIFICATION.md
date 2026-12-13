# Mesh HTTP qualification

Technical Preview `0.1.0` is documented in [RELEASE-0.1.0.md](RELEASE-0.1.0.md). Production `src/` at that tag matches `58839b564fb4a1d7bacaf4a009603e0f8ec6416b`.

`0.2.0` approved `src/` is `0f1261a9ab489b287daa1c04600d153f85bf7f88`. `HttpSynchronousInvoker` takes `ServiceResolver` plus required `DestinationTrust`. Local `DestinationPolicyLookup` is optional when the resolver is `StaticServiceResolver`. Expected destination membership is assessed before request bytes are sent. That constructor change is not a patch on `0.1.0`. Migration: [MIGRATION-0.2.0.md](MIGRATION-0.2.0.md).

## Commits

- Implementation: `1c06c89`
- Socket qualification: `6ad2c0c`
- Security, TLS, limits, and measured performance: `58839b5`

## Destination security

Destinations still come only from local transport policy for the selected instance. Discovered metadata cannot disable TLS verification. Addresses are not credentials.

Optional `TransportPolicy::$allowedPeerAddresses` pins the connected IP via `CURLOPT_RESOLVE` and checks `CURLINFO_PRIMARY_IP`. Empty pins keep Docker service names and private hostnames valid. When pins are set, DNS answers cannot select an address outside the list.

Residual DNS rebinding remains if plain HTTP is authorized **and** no IP pin is configured. HTTPS with certificate and hostname verification is the confidentiality and server-authentication control.

Redirects are `TransportException`. `FOLLOWLOCATION` stays false. `HTTP(S)_PROXY` is ignored.

## TLS

`CurlHttpTransport` never sets `CURLOPT_SSL_VERIFYPEER` false or `CURLOPT_SSL_VERIFYHOST` other than 2. Isolated CA files are passed as `tlsCaFile` (`CURLOPT_CAINFO`).

## Replay

`InMemoryReplayGuard` is process-local. The PHP built-in server re-includes the router per request, so the live replay fixture uses a temp `FileReplayGuard`. Production workers must hold one `InMemoryReplayGuard` for the process.

## Payload

JSON, TOON (`application/toon`), XML, text, empty, and binary bytes pass through `CurlHttpTransport` unchanged. Multipart with a boundary parameter is preserved on a raw TCP echo. PHP SAPI empties `php://input` for `multipart/form-data`; that is a SAPI limit, not a cURL rewrite.

Responses abort in `CURLOPT_WRITEFUNCTION` at 5 MiB. Invocation requests above 1 MiB fail in `InvocationRequest`.

## PHP 8.2

Local developer PHP on the qualification host was `8.5.6`. GitHub Actions for published `0.1.0` used PHP 8.2 and PHP 8.5. Local `0.2.0` candidate work is PHP 8.5.6 until remote CI runs. PHP 8.2 was not installed on this host for the candidate. CI matrix files were not changed.

## Real GEMVC Docker lab

Two Apache GEMVC applications (sales, inventory) invoked each other over mesh-http on Docker network `gemvc-mesh-lab`. See lab commit `0b09816` and `docs/RELEASE-0.1.0.md`.

## Fast Internal Trust

HMAC and Ed25519 are not implemented.
