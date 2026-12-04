# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-04

### Fixed

- Isolate shipped tests in the `ed25519-test` collection and declare their package dependencies.
- Redact keypair printing and invalid seed diagnostics while retaining the existing constructor, matching and accessors.
- Clarify verification contract failures and the security limitations in English, Chinese and Scribble documentation.

### Added

- Independent SHA-512 known-answer and padding/block-boundary tests.
- Pinned 210-case Wycheproof Ed25519 corpus, with explicit handling of malformed lengths, small-order keys and mixed-order verification policy.
- Opt-in deterministic benchmark reporting median and p95 latency; non-timing smoke tests.
- Mandatory OpenSSL cross-check enforces at least 1000 cases, explicitly checks both verification directions and cleans up temporary key files.
- Regression tests for keypair printing, malformed seeds and struct API compatibility.

## [0.1] - 2026-11-04

### Added

- Pure-Racket Ed25519 signatures (RFC 8032): `generate-keypair`,
  `secret->public`, `sign`, `verify`, `keypair-public`, `keypair-secret`
  and the `ed25519-keypair` transparent structure. No FFI and no native
  dependency; the shipped collection depends on `base` alone.
- Cofactorless verification aligned with OpenSSL 3: non-canonical
  encodings, `S >= L` scalars, and small-order public keys are rejected;
  `verify` never raises on untrusted bytes.
- All RFC 8032 §7.1 test vectors pass byte-for-byte; 1000+-case
  randomized cross-validation against OpenSSL 3 with byte-identical
  signatures; negative, property, and fuzz test suites.
- Scribble documentation with executable examples.

[Unreleased]: https://github.com/turlamai/ed25519/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/turlamai/ed25519/compare/v0.1...v0.1.1
[0.1]: https://github.com/turlamai/ed25519/releases/tag/v0.1
