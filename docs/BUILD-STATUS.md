# JULYSES v0.9.2 — build and validation status

## Changes

- Final-component symlink/reparse-point protection is now applied when opening the encrypted catalogue and advisory lock file. Unix uses `O_NOFOLLOW | O_CLOEXEC`; Windows opens the reparse point itself and rejects reparse attributes.
- Session frame parsing rejects empty AEAD payloads, all-zero session IDs, and `u64::MAX` sequence values before allocating the payload copy.
- Added five regression tests for malformed session frames and lock-file symlink rejection (25 Rust tests are now present in source).
- Added libFuzzer targets for the session frame decoder and envelope inspector.
- CI matrix covers Ubuntu, Windows, macOS, release tests, Clippy, temporary rustfmt normalization, WASM compile-check, and JS SDK tests.
- Added a scheduled Rust dependency audit workflow.

## Validation in authoring environment

- JavaScript syntax and SDK checks: run locally before packaging (see release report).
- Rust compiler: unavailable (`rustc` and `cargo` are not installed).
- Network access to Rust distribution servers: unavailable in the authoring container, so a local toolchain install could not be completed.
- Therefore no Rust compile/test/Clippy result is claimed. The CI workflow must run against the exact commit.

## Security limitations

- File-backed key provider still decrypts the catalogue into process memory for operations; it is not equivalent to a hardware-backed non-exportable key provider.
- Advisory file locks coordinate cooperating JULYSES processes only.
- Parent directory permissions and protection against same-user malicious modification remain deployment responsibilities.
- No monotonic rollback anchor is implemented.
- No OS DPAPI/CNG, Keychain, Secret Service, TPM or HSM implementation is included in this release.
- PSK sessions still do not provide forward secrecy or authenticated network key agreement.
- Fuzz targets are supplied but have not yet been run in this environment.
- No independent security audit or certification has been performed.
