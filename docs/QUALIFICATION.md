# Mesh HTTP Phase 3 qualification

Do not publish `0.1.0` from this note. Remote git, tags, and Packagist are out of scope.

## Commits

- Implementation: `1c06c89`
- Socket qualification: `6ad2c0c`
- This qualification commit is recorded in `docs/validation/commits.txt` after it is created.

## Destination security

Destinations still come only from local `StaticPeer` records. Addresses are not credentials.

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

This machine has PHP `8.5.6` only (`php8.2` not installed). PHP 8.2 was not executed locally. Remote CI is pending repository approval.

## Fast Internal Trust

HMAC and Ed25519 are not implemented.
