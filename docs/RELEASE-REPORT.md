# JULYSES v0.9.0 release report

## Implemented in this package

- Rust workspace version and SDK metadata standardized to 0.9.0.
- Catalogue and lock-file final-component symlink/reparse-point defenses.
- Strict JSP1 packet validation: valid direction, nonzero session identifier, non-terminal sequence, bounded frame, and at least a complete 128-bit AEAD tag.
- Five new Rust regression tests (25 Rust tests are present in source in total).
- Fuzz targets for `SecurePacket::decode` and `inspect`.
- GitHub Actions matrix for Linux, Windows, macOS, WASM compilation, JavaScript SDK tests, and scheduled dependency auditing.
- Security disclosure policy and public transparency guidance.

## Checks actually executed here

- `node --test sdk/test/*.js`: 28 passed, 0 failed.
- `./scripts/check-js.sh`: passed.
- ZIP integrity: checked after packaging.

## Checks not executed here

- `cargo fmt`, `cargo test`, `cargo clippy`, release build, WASM build, and fuzzing.
- Reason: this authoring environment has neither `cargo` nor `rustc`, and DNS/network access to Rust distribution servers is unavailable.
- No claim is made that the Rust layer compiles or that its 25 source tests pass until the exact commit is validated by CI on Linux, Windows, and macOS.

## Release gate

Do not treat v0.9.0 as production-ready. First push it to a GitHub repository and require all native CI jobs to pass. Resolve platform-specific failures, commit a generated `Cargo.lock` for reproducible workspace builds, run fuzz jobs, and obtain an independent security review before a v1.0 release.
