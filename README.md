# JULYSES — Just Universally Local Yet Secure Encrypted Solution

**JULYSES is an embeddable, application-agnostic security adapter.** It is imported or linked as a module and invoked by a host application whenever data is created, transformed, transmitted, stored, retrieved or deleted. It is not installed as a separate service, does not open a network port, and does not require a daemon.

## Canonical naming

The product is always written **JULYSES**. Public JavaScript identifiers are `createJULYSES`, `JULYSESError`, `JULYSES_API_VERSION` and `JULYSES_MODULE_VERSION`. Rust crate names are `julyses-core` and `julyses-wasm` (Cargo package names are lowercase). Protocol identifiers use the `JULYSES/...` namespace. The package name is `julyses-module-sdk`.

## v0.9.2 capabilities

- `codec`: authenticated encrypt/decrypt and JSON serialization.
- `crypto provider`: concrete Web Crypto implementation using AES-256-GCM and authenticated context binding.
- `streaming`: concrete HKDF-SHA-256 + AES-256-GCM chunk provider, with ordered sequence numbers and authenticated final manifest.
- `communication`: segment-specific protection for HTTP, WebSocket, WebRTC, IPC, RPC, queues, events, file transfer, email and synchronization.
- `sessions`: JS session lifecycle facade plus a Rust `PskSessionProvider` reference implementation with direction-separated traffic keys, expiry, context binding and strict replay/order rejection. The Rust provider is not yet bridged into the JS SDK; it requires a pre-provisioned shared root key and does not provide forward secrecy.
- `processing`: authenticated decrypt-transform-encrypt pipeline.
- `storage`: generic protected facade for key-value, blob, object, document, record, file, cache, database field, queue and backup storage.
- `keyManagement`: policy-gated key creation, rotation, revocation and metadata lookup delegated to the injected key provider.
- `KeyProvider` Rust trait: opaque key references, in-provider encrypt/decrypt, HKDF derivation, rotation, purpose-bound wrapping/import and revocation. `EncryptedFileKeyProvider` persists an AES-GCM-encrypted key catalogue under an externally supplied master key and accepts a `NativeMasterKeySource` adapter; `MemoryKeyProvider` remains test-only.
- v0.6 SDK supports preferred opaque key handles (`resolveHandle` + `encryptWithKey` / `decryptWithKey`); the raw-byte `resolve` path remains only for v0.5 compatibility and is deprecated.
- `integrity`: Web Crypto SHA-256 digest and verification provider.
- `access`, `audit`, `lifecycle`: provider-based controls.

## Minimal embedding with concrete Web Crypto

```js
import { createJULYSES } from './sdk/src/index.js';
import { createWebCryptoProvider } from './sdk/src/webcrypto-provider.js';

const julyses = createJULYSES({
  crypto: createWebCryptoProvider(),
  keys: platformKeyProvider,       // OS keystore / TPM / protected vault adapter
  policy: localPolicyProvider,     // fail-closed authorization
  audit: localAuditSink,
  identity: {
    applicationId: 'com.example.product',
    tenantId: 'local-user',
    securityDomainId: 'com.example.product.local-domain'
  }
});

const ciphertext = await julyses.codec.seal(data, {
  segment: 'database-field',
  resource: 'customer/123/email',
  purpose: 'personal-data',
  keyRef: 'vault/customer-data'
});
```

The host supplies key custody, policy, audit and storage/transport adapters. `createWebCryptoKeyProvider()` is a volatile browser reference provider that keeps non-extractable `CryptoKey` objects in memory; it is useful for development and controlled local sessions but loses keys on process/module disposal. For durable production custody, implement the Rust `KeyProvider` contract using an OS keystore, TPM, Secure Enclave or HSM. `createWebCryptoProvider()` is real platform cryptography. Never use `UnsafeTestCryptoProvider` outside tests.

## Validation

Run:

```sh
cd sdk && npm test
bash scripts/check-js.sh
```

The v0.7 SDK tests exercise real Web Crypto AES-GCM and HKDF streaming, including opaque non-extractable key handles. Rust unit tests have been added for encrypted native key-store persistence, wrapped-key re-binding, purpose binding and PSK session packet framing, but could not be executed here because `cargo`/`rustc` are absent. The PSK session provider is not a forward-secret network handshake. Rust/WASM compilation, cross-language vectors, fuzzing, OS-native key-provider integration, a reviewed Noise/HPKE session provider and independent security review remain outstanding. See `docs/BUILD-STATUS.md`, `docs/RUST-TEST-STATUS.md`, `docs/NATIVE-CORE.md`, `docs/KEY-PROVIDER.md` and `docs/SESSION-PROVIDER.md`.

**This release is a development prototype, not a production-certified security product.**


### v0.9.1 native hardening

This release continues the native security core in Rust. It adds cross-process key-catalogue locking, serialized initialization, symlink target checks, safer Windows atomic replacement and lock-aware revocation. Rust compilation and tests still require execution in the included Linux/Windows/macOS CI workflow; they were not run in the authoring environment. See `docs/V0.8.0-HARDENING.md`.


## v0.9.1 — Security Assurance Preview

This release adds final-component symlink/reparse-point defenses for the encrypted key catalogue and lock file, stricter `JSP1` packet validation, parser fuzz targets, cross-platform GitHub Actions, a scheduled Rust dependency audit, and public security-disclosure guidance.

Rust code still requires execution on the included CI runners; the authoring environment did not have a Rust toolchain. See `docs/BUILD-STATUS.md` and `docs/CI-TESTING.md`.


### v0.9.2 CI remediation

This test candidate isolates the native file-locking provider from `wasm32` builds and invokes the repository JavaScript validation script through Bash. The CI workflow temporarily normalizes Rust formatting in the runner before running the strict formatting check and native tests. This is a diagnostic workaround only: it does not update the checked-in source tree. Run `cargo fmt --all` and commit the formatted Rust files before treating formatting as a repository release gate.
