# JULYSES implementation roadmap

## v0.6.0 — opaque key custody and PSK session reference

Completed in source: provider traits, volatile test provider, HKDF derivation, key wrapping/import, rotation/revocation, PSK session reference, SDK opaque handles and tests.

## v0.7.0 — native encrypted key catalogue and session framing

Implemented in source:
- Encrypted file-backed key catalogue protected by a caller-supplied 256-bit master key.
- `NativeMasterKeySource` contract for OS-keystore-backed master-key retrieval.
- Purpose-bound `JYK2` data envelopes and `JWK2` wrapped-key envelopes, including key-reference re-binding and `JYK1` read compatibility.
- Bounded `JSP1` session packet transport framing.
- Root-key purpose validation and additional Rust tests.

Not implemented in this release: concrete Windows/macOS/Linux/TPM/HSM adapters, a Noise/HPKE forward-secret handshake, cross-process key-store locking, and native-to-JS bridge.

## v0.8.0 — authenticated forward-secret sessions and platform custody

- Integrate a reviewed Noise implementation (prefer a maintained audited crate; do not hand-roll the protocol).
- Validate peer static identities against an injected trust store and bind tenant/application/security-domain claims into the handshake transcript.
- Implement concrete Windows CNG/DPAPI, macOS Keychain and Linux Secret Service adapters.
- Add direct TPM2/HSM `KeyProvider` adapters where key handles can remain non-exportable.
- Add crash-safe multi-process key-store locking and migration/recovery semantics.

## v0.9.0 — production integration and portability

- Complete Rust/WASM and native builds.
- Cross-language known-answer vectors between Rust and Web Crypto providers.
- Database and filesystem adapters with atomic transactions.
- HTTP/WebSocket/IPC adapters and transport conformance suite.
- Fuzzing, dependency audit, threat-model review and external security assessment.


## v0.8.0 — native key-store hardening

- Cross-process key catalogue locking and serialized initialization.
- Safer atomic replacement on Windows and symlink target rejection.
- Lock-aware revocation semantics.
- CI matrix for Rust checks on Linux, Windows and macOS.


## v0.9.0 — platform key custody and reviewed sessions (planned)

- Concrete OS key store adapters with platform-specific integration tests.
- TPM/PKCS#11 provider contracts and, where feasible, concrete providers.
- Monotonic rollback protection.
- Reviewed Noise-based forward-secret session provider.
- Cross-platform fuzzing and fault-injection tests.
