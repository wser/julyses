# JULYSES v0.9.1 — Test Readiness Candidate

## Scope

This release candidate focuses on making the existing v0.9.0 codebase testable and enforcing consistent CI gates. It does not claim new cryptographic assurance and does not introduce a new session protocol or native OS key-store implementation.

## CI gates

- Rust formatting check (`cargo fmt --all -- --check`).
- Rust debug tests on Ubuntu, Windows, and macOS.
- Clippy with warnings denied on all three native operating systems.
- Rust release-mode tests on all three native operating systems.
- WASM target compilation check.
- JavaScript SDK syntax and unit tests.
- JSON schema and SDK version integrity checks.
- Existing scheduled dependency audit and manually dispatched fuzz workflow are retained.

## Validation performed in the authoring environment

The Rust toolchain (`cargo` and `rustc`) is not installed in this environment, so Rust compilation, formatting, Clippy, WASM compilation, and fuzzing were not executed here. These checks must pass in GitHub Actions before the release candidate is accepted.

Run locally where Rust and Node.js are installed:

```sh
./scripts/test-rust.sh
npm test --prefix sdk
npm run check --prefix sdk
./scripts/check-js.sh
```

## Release acceptance criteria

1. All Linux, Windows, and macOS native CI jobs pass.
2. WASM compilation passes.
3. JavaScript SDK tests and repository checks pass.
4. Dependency audit has no unresolved critical/high advisories, or documented and approved exceptions.
5. Fuzz targets run for a meaningful duration and findings are triaged.
6. A `Cargo.lock` is generated and committed for the workspace before a stable release.
7. Independent security review is completed before any production-security claim.

## Known limitations carried forward

- The PSK session provider is not a full network handshake and does not provide forward secrecy.
- The encrypted file key provider is not equivalent to a hardware-backed, non-exportable OS keystore.
- No independent cryptographic review, side-channel review, certification, or rollback-protection claim is made.
