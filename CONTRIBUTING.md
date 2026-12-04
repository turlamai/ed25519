# Contributing

Thanks for considering a contribution.

## Ground rules

- **Correctness over everything.** This package implements Ed25519
  (RFC 8032). Do not "optimize" the algorithm in ways that change
  semantics; do not invent cryptographic shortcuts.
- **No new dependencies.** The shipped `ed25519` collection must depend
  on `base` alone — that is the reason this package exists. Shipped test collection dependencies are declared in `deps` for
  `raco setup --check-pkg-deps`; keep them out of the runtime library.
- **Never skip or weaken a cryptographic test to make CI green.** If a
  test fails, the implementation is wrong or the test is wrong; say
  which and why.

## Workflow

1. `git pull --rebase` on `main`; keep the working tree clean.
2. For behavior changes, open an issue first so the change can be
   discussed before code lands.
3. Keep one logical change per pull request; keep `main` green.
4. Run the full gate locally before pushing:

   ```sh
   raco pkg install --auto --link --name ed25519 "$PWD"
   raco test -p ed25519
   raco setup --doc-index --check-pkg-deps --pkgs ed25519
   ```

   With an OpenSSL 3 CLI available (`ED25519_OPENSSL=/path/to/openssl`),
   the cross-check runs for real; on machines without one it skips and
   CI runs it on Ubuntu instead.

5. Public API changes update the Scribble documentation and both READMEs
   (English and Chinese) in the same pull request.
6. Add release notes to `CHANGELOG.md` (Keep a Changelog format) for
   anything user-visible.

## Tests

All test files live in the private `ed25519-test/` collection:

- `rfc8032.rkt` — every RFC 8032 §7.1 vector, byte-for-byte;
- `negative.rkt` — tampering, malleability, non-canonical encodings,
  small-order keys, contract violations;
- `property.rkt` — determinism and roundtrip properties;
- `fuzz.rkt` — malformed cryptographic values return false; argument
  contract violations raise;
- `sha512.rkt` — independent known answers and block boundaries;
- `keypair-privacy.rkt` — redacted printer and seed errors;
- `wycheproof.rkt` — pinned adversarial vectors and subgroup policy;
- `benchmark.rkt` — opt-in latency benchmark and smoke tests;
- `cross-check.rkt` — OpenSSL 3 interop (skips without OpenSSL 3).

`raco test -p ed25519` must pass on Racket 9.0 and 9.3 before any push
to `main`.

## Benchmark

After installing the package, run:

```sh
racket -l ed25519-test/benchmark -m -- --samples 100 --warmup 10
```

The tool reports wall-clock p50/p95 for derivation, signing and
verification of fixed synthetic fixtures, in milliseconds. Record Racket
version, VM, OS and machine with results; compare runs on the same host.
The normal test suite exercises only a tiny smoke test with no timing
threshold; timing is not evidence of constant-time behavior.

## Release checklist

- Confirm all seven CI jobs are green for the exact release commit,
  including the mandatory OpenSSL 3 job (at least 1000 cases).
- Confirm package installation, dependency checks and Scribble build.
- Record benchmark results with environment details.
- Move the Unreleased entries to the dated version in CHANGELOG and
  ensure info.rkt, tag and release notes agree.
- Do not claim independent audit or constant-time signing.

## License

By contributing you agree your contributions are licensed under the
Apache License, Version 2.0.
