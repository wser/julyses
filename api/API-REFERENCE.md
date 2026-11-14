# JULYSES API reference — API 1.0 / module 0.9.1

## Canonical exports

- Product: `JULYSES`
- Factory: `createJULYSES(options)`
- Error: `JULYSESError`
- Constants: `JULYSES_API_VERSION`, `JULYSES_MODULE_VERSION`
- Crypto providers: `createWebCryptoProvider()`, `createWebCryptoDigestProvider()`
- Protocol identifiers: `JULYSES/1`, `JULYSES/SESSION/1`, `JULYSES/STREAM/1`
- Rust crates: `julyses-core`, `julyses-wasm` (Cargo package names are lowercase by convention)

## Initialization

`createJULYSES({ crypto, keys, policy, sessionProvider?, audit?, identity })` creates an in-process instance. It opens no port, creates no background service, and performs no persistence by itself.

The policy provider and key provider are mandatory. Authorization must fail closed. The crypto provider must implement AES-256-GCM-compatible key handling; the supplied Web Crypto provider requires exactly 32-byte keys.

## Web Crypto provider

```js
import { createJULYSES, createWebCryptoProvider } from 'julyses-module-sdk';

const julyses = createJULYSES({
  crypto: createWebCryptoProvider(),
  keys: platformKeyProvider,
  policy: localPolicyProvider,
  identity: { applicationId: 'org.example.app', tenantId: 'local', securityDomainId: 'org.example.app' }
});
```

The Web Crypto object envelope uses AES-256-GCM, a random 96-bit nonce and AAD containing the `JULYSES1` envelope marker plus the caller context. The streaming provider derives a per-stream key and nonce prefix using HKDF-SHA-256. See `docs/PROVIDER-CONTRACTS.md` for exact contracts and limitations.

## Key management

- `keyManagement.create({ keyRef?, algorithm?, purpose?, metadata? })` delegates generation/custody to `keys.create`. Only `AES-256-GCM` is accepted in this version and `extractable: false` is requested.
- `keyManagement.rotate(keyRef, options?)` delegates rotation; existing data re-encryption is not implicit.
- `keyManagement.revoke(keyRef, options?)` delegates revocation.
- `keyManagement.describe(keyRef)` returns provider-defined metadata only.

JULYSES v0.7.0 retains opaque key handles: `keys.resolveHandle` returns a provider-owned handle and the crypto provider implements `encryptWithKey`, `decryptWithKey`, and `createStreamWithKey`. The legacy `keys.resolve` raw-byte contract is retained only for v0.5 compatibility and is deprecated. The Rust `KeyProvider` trait exposes operations by key reference and has no key-export method. See `docs/KEY-PROVIDER.md`.

## Streaming

`streaming.seal(source, options)` returns an async iterable of encrypted `JULYSES/STREAM/1` chunk frames followed by an authenticated final manifest. `streaming.open(frames, options, sink)` stages plaintext in a transactional sink. The sink must not make plaintext visible until `commit`; on failure JULYSES invokes `abort`.

## Other API families

- `codec`: `seal`, `open`, `sealJson`, `openJson`.
- `communication`: `protect`, `unprotect`, `send`, `receive`, `segments`.
- `sessions`: provider-backed `create`, `accept`, `close`, `closeAll`; replay protection and expiry are enforced by the facade.
- `storage`: `wrap`, `forType`, `types`, `adapters`.
- `processing`: decrypt-transform-encrypt pipeline.
- `integrity`: provider-backed digest and verification.
- `access`: explicit authorization checks.
- `audit`: append security events.
- `lifecycle`: `lock`, `unlock`, `isLocked`, `withOperation`.

## Compatibility

API 1.0 wire namespace remains stable. The module version is 0.9.1. Rust `julyses_core::KeyProvider` supports opaque key creation, HKDF derivation, purpose-bound authenticated wrapping/import, rotation, revocation and provider locking. `EncryptedFileKeyProvider` persists an encrypted key catalogue under an externally supplied master key. Rust `julyses_core::SessionProvider` exposes the PSK reference session implementation, and `SecurePacket` provides bounded `JSP1` transport framing.


## Native key store and session transport (v0.7.0)

Rust `EncryptedFileKeyProvider` stores the key catalogue encrypted under an externally supplied 256-bit master key. `NativeMasterKeySource` can connect an OS keystore adapter; hardware-backed non-exportable providers should implement `KeyProvider` directly. New key envelopes use `JYK2`; wrapped-key envelopes use `JWK2`. Rust `SecurePacket` supports bounded `JSP1` frame encoding and decoding.


## Native key-store hardening (v0.9.1)

`EncryptedFileKeyProvider` now uses an OS advisory lock file (`<catalogue>.lock`) around initialization and each load/operation/persist transaction. Lock acquisition is bounded to five seconds and returns `StorageBusy` on contention. Catalogue and lock paths reject symlinks and non-regular files at open time. Windows replacement uses `MoveFileExW` with replace-existing and write-through flags; Unix uses same-filesystem rename. These controls coordinate cooperating JULYSES processes; they do not defend against a malicious same-user process with write access to the parent directory.
