# Mesh HTTP benchmark

Measured, not estimated. HMAC and Ed25519 were not implemented. Fast Internal Trust remains deferred.

- Hardware/OS: `Darwin MacBook-Air-von-Ali.fritz.box 25.6.0 Darwin Kernel Version 25.6.0: Fri Jul 31 19:16:20 PDT 2026; root:xnu-12377.161.14~5/RELEASE_ARM64_T8142 arm64`
- PHP: `8.5.6`
- OpenSSL: `OpenSSL 3.6.2 7 Apr 2026`
- Runtime: php-cli + PHP built-in server + CurlHttpTransport
- Concurrency: 1 (synchronous)

Sequential loopback HTTP. A is raw POST /echo without mesh headers. B is HttpSynchronousInvoker to ledger POST /echo with RS256 request and response authentication, returning the same application bytes. Warmup 2 requests per size, then N samples. Latency is wall microseconds of the full round trip. CPU is ru_utime+ru_stime delta. Memory is PHP memory_get_peak_usage(true) in the client process. HMAC and Ed25519 were not implemented.

| Size | Samples | A RPS | A median µs | A p95 | A p99 | B RPS | B median µs | B p95 | B p99 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| empty | 20 | 3552.6 | 254 | 476 | 478 | 365.0 | 2382 | 5270 | 5937 |
| 1KiB | 20 | 3977.5 | 251 | 270 | 284 | 433.4 | 2300 | 2370 | 2388 |
| 10KiB | 20 | 4160.1 | 248 | 256 | 259 | 420.2 | 2379 | 2419 | 2491 |
| 100KiB | 10 | 2440.8 | 410 | 454 | 454 | 290.6 | 3430 | 3545 | 3545 |
| 1MiB | 5 | 592.7 | 1687 | 1736 | 1736 | 71.4 | 13981 | 14635 | 14635 |

## Component overhead (median µs, 1 KiB probe, 20 samples, no HTTP)

- `payload_sha256_1KiB_median`: 4
- `workload_rs256_sign_median`: 660
- `workload_rs256_verify_median`: 39
- `membership_assess_median`: 106
- `replay_accept_median`: 1

Raw numbers: `docs/validation/benchmark.json`.
