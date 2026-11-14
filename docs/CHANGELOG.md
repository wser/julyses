# JULYSES changelog

## v0.6.0 — opaque key providers and Rust PSK sessions

- Added Rust `KeyProvider` trait with opaque key references and no key export method.
- Added volatile `MemoryKeyProvider` for Rust tests/prototypes: AES-256-GCM, HKDF-SHA-256 derivation, metadata, lock/unlock, revocation, rotation and authenticated key wrapping/import.
- Bound key-wrap envelopes to the destination key reference and caller recovery context.
- Added Rust `SessionProvider` contract and `PskSessionProvider` reference implementation.
- Added direction-separated session traffic keys, peer/session/direction/sequence context binding, TTL, close/revocation and strict replay/out-of-order rejection.
- Added preferred JS opaque-handle flow (`resolveHandle`, `encryptWithKey`, `decryptWithKey`, `createStreamWithKey`).
- Added volatile Web Crypto key provider that holds non-extractable AES-GCM and HKDF CryptoKeys without returning raw key bytes.
- Added SDK tests for opaque-key object encryption and authenticated streaming.
- Rust unit tests were added but could not be executed because the environment has no Rust toolchain.
- Explicitly documented that the PSK session provider has no forward secrecy and is not a general network handshake.




## v0.7.0 — native key persistence and session transport

- Added encrypted file-backed native key provider with externally supplied master key.
- Added NativeMasterKeySource integration contract for platform keystore adapters.
- Introduced JYK2 purpose-bound key envelopes and JWK2 wrapped-key envelopes.
- Fixed wrapped-key import to support re-binding under a new local reference.
- Preserved JYK1 data decryption and v0.6 wrapped-key import compatibility.
- Added bounded JSP1 session packet serialization.
- Enforced session-root key purpose.
- Added native core documentation and Rust tests; Rust compilation remains unverified in this environment.


## v0.8.0 — native key-store hardening (Rust-only)

- Added cross-process advisory locking for the encrypted key catalogue, with bounded wait and explicit busy errors.
- Serialized first-time catalogue creation.
- Rejected symlink and non-regular-file catalogue/lock targets.
- Replaced the Windows delete-then-rename sequence with `MoveFileExW` replacement/write-through semantics.
- Made in-memory key revocation respect provider lock state.
- Added concurrent multi-instance and symlink regression tests.
- Added stable Rust toolchain configuration and Linux/Windows/macOS CI checks.
- Rust tests are authored but remain unexecuted in the current environment because the Rust toolchain is unavailable.


## v0.9.0 — Security Assurance Preview

- Hardened catalogue and lock-file opening against final-component symlink/reparse-point following.
- Added strict session-frame checks for empty AEAD envelopes, zero session identifiers, and terminal sequence values.
- Added malformed-frame regression tests and parser fuzz targets.
- Expanded CI to Linux, Windows, macOS, WASM compilation, and JavaScript SDK tests.
- Added scheduled dependency auditing and security disclosure guidance.
- Documented the transparent/open security model and free cross-platform CI options.

Rust compilation and tests have not been executed in the authoring environment; CI must validate the exact commit before treating these changes as verified.

## v0.9.1 — Test Readiness Candidate

- Promoted Rust formatting from an auto-formatting CI step to a strict `rustfmt --check` gate.
- Split CI into native Linux/Windows/macOS, WASM, JavaScript SDK, and source-package integrity jobs.
- Added explicit SDK syntax validation and package-version assertion.
- Updated the local Rust test script to match the strict CI gate.
- No cryptographic protocol or key-management behavior is intentionally changed in this test-readiness release.

## v0.9.2 — CI remediation candidate

- Moved the native file-locking dependency behind a non-WASM target dependency.
- Excluded the native file-backed key-provider module from `wasm32` builds; WASM keeps the portable cryptographic core.
- Changed the repository JavaScript check to invoke Bash explicitly, avoiding dependence on the executable bit preserved by a Git client or upload method.
- Added a temporary CI formatting-normalization step so native tests can proceed and expose compiler/test failures beyond the initial rustfmt blocker. This does not commit formatted files back to the repository; run `cargo fmt --all` locally and commit the resulting changes before a stable release.
- No cryptographic algorithm, envelope format, or session protocol change is intended.
