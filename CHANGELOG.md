# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.24] - 2026-12-14

### Changed

- Converge otel v0.1.31 (tls v0.1.29 and grpc-zig v0.1.17) and fips v0.1.4 for SONNY-6477.

## [0.1.23] - 2026-11-17

### Changed

- otel v0.1.29 -> v0.1.30, whose tree (slog, json, config, yaml, metrics, tls, grpc-zig v0.1.16) is on thread-pool v0.2.11, so this library and its consumers resolve a single otel and thread-pool (SONNY-6630).

## [0.1.20] - 2026-10-12

- Verify OpenSSL release signatures against exact primary-key fingerprints, including certified signing subkeys (SONNY-4865).
- Require authenticated OpenSSL 3.6.5 provisioning and real-signature regression checks in CI.
- Pin the formatter component to Zig 0.16.0 so release checks use the project compiler.

## [Unreleased]

### Fixed

- `mfa.generateCode` and the `mfa.verifyCode*` functions refuse secrets with fewer than 10 bytes
  and secrets of zero bytes with `error.InvalidBase32` (SONNY-8472).
- `mfa.enroll` and `ApiKeyManager.createKey` wipe the new secret when they fail (SONNY-8472).
- `MfaConfig.step_seconds` is limited to one day, and time steps no longer overflow (SONNY-8472).
- `ApiKeyManager.createKey` accepts every `expires_in_seconds`; a sum outside the 64-bit range is
  set to its limit (SONNY-8472).

## [0.1.25] - 2026-12-21

### Changed

- Align otel v0.1.32 for Geode (SONNY-6477).

## [0.1.15] - 2026-09-15

### Changed

- Converge grpc_zig v0.1.10 (GAP-0838 diamond sync).

## [0.1.14] - 2026-09-12

### Changed

- Converge thread_pool v0.2.7, fips v0.1.1, protobuf v0.1.5, config v0.1.13 (GAP-0838 diamond sync).

## [0.1.13] - 2026-09-12

### Changed

- Converge thread_pool v0.2.7, fips v0.1.1, protobuf v0.1.5 (GAP-0838 diamond sync).

## [0.1.7] - 2026-06-12

### Added

- Working basic example wired into `zig build example`
- Adversarial integration coverage (malformed keys, MFA config edges, recovery + replay lifecycle)

### Changed

- Explicit error sets on all public fallible functions (breaking API cleanup)
- Thread-safe `ApiKeyManager` with owned `validateKey` copies and optional pepper + max\_keys
- MFA `verifyCodeOnce` replay rejection and matched TOTP timestep exposed
- TOTP hot-path base32 decode moved to stack buffer (zero heap per verify)

### Fixed

- HMAC total sort order (key, value) — deterministic HMAC for duplicate keys
- `ApiKeyManager` cleanup reclaims revoked tombstones (max\_keys recovery)
- RFC 4648 base32 padding symmetry + exact-length decode (all 7 test vectors)
- `verifyScratchCode` release-mode length guard, TOCTOU/normalization docs, error-path zeroization
- CSPRNG recovery codes (160-bit, single-use, constant-time) replacing predictable codes
- `io.randomSecure` for credential generation — fail closed on entropy starvation
- `MfaConfig` validation rejects `digits=0` silent bypass

### Security

- Gate deterministic MFA secrets to test builds only
- Scratch code zeroization in `Enrollment.deinit` before free

### Documentation

- Comprehensive usage guide (token format config, HMAC chains, MFA knobs, recovery/replay lifecycle)
- Gap closure round 1 audit + refreshed gap analyses

## [0.1.6] - 2026-06-02

### Changed

- Converge `tls` dep onto v0.1.9 to resolve GAP-0838 diamond sync

## [0.1.5] - 2026-05-31

### Changed

- Converge dependency graph pins across four iterations
- Bump release to v0.1.5 (tagged sibling deps)

## [0.1.4] - 2026-05-02

### Changed

- Converge sibling dependency pins; release v0.1.4

## [0.1.3] - 2026-05-02

### Fixed

- Hardcode `enabled=false` to dodge Zig 0.16 `build_options` dedup regression; bump v0.1.3

## [0.1.2] - 2026-05-02

### Changed

- Bump release to v0.1.2 (tagged sibling deps)

## [0.1.1] - 2026-05-02

### Changed

- Bump release to v0.1.1 (tagged sibling deps)

## [0.1.0] - 2026-05-02

### Added

- HMAC-SHA256 record hashing, HKDF key derivation, and chain tamper detection
- API key management (create, validate, revoke, Bearer token parsing, scoped access)
- MFA/TOTP enrollment, code generation, and verification (RFC 6238)
- OpenTelemetry observability seam gated behind `-Dwith_otel` (no-op by default)
- Diamond-dep detector pre-commit hook
- CI/CD pipeline with Zig 0.16.0 runners
- Standardised `.pre-commit-config.yaml` from geode upstream

### Fixed

- Zig 0.16.0 compatibility (`Thread.Mutex` → `Io.Mutex`, `Mutex.lock`/`init` API updates)

[Unreleased]: https://gitlab.com/devnw/zig/auth/-/compare/v0.1.7...HEAD
[0.1.7]: https://gitlab.com/devnw/zig/auth/-/compare/v0.1.6...v0.1.7
[0.1.6]: https://gitlab.com/devnw/zig/auth/-/compare/v0.1.5...v0.1.6
[0.1.5]: https://gitlab.com/devnw/zig/auth/-/compare/v0.1.4...v0.1.5
[0.1.4]: https://gitlab.com/devnw/zig/auth/-/compare/v0.1.3...v0.1.4
[0.1.3]: https://gitlab.com/devnw/zig/auth/-/compare/v0.1.2...v0.1.3
[0.1.2]: https://gitlab.com/devnw/zig/auth/-/compare/v0.1.1...v0.1.2
[0.1.1]: https://gitlab.com/devnw/zig/auth/-/compare/v0.1.0...v0.1.1
[0.1.0]: https://gitlab.com/devnw/zig/auth/-/releases/v0.1.0
