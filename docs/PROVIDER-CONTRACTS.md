# JULYSES v0.7.0 — provider contracts

JULYSES is an embeddable module. Providers are injected by the host application; JULYSES does not install a service, open a listening socket, or silently persist application data.

## CryptoProvider

Required:

- `encrypt({ data, secret, context }) -> Uint8Array`
- `decrypt({ envelope, secret, context }) -> Uint8Array`

For streaming:

- `createStream({ secret, streamId, contextPrefix }) -> { encrypt, decrypt, close }`

The v0.6 `createWebCryptoProvider()` is a concrete implementation using platform Web Crypto:

- AES-256-GCM with a 128-bit authentication tag for objects.
- HKDF-SHA-256 followed by AES-256-GCM for stream keys.
- Random 96-bit nonces for individual object envelopes.
- Stream nonce construction: 32-bit derived prefix + 64-bit monotonic sequence.
- Context is authenticated as additional authenticated data (AAD).
- The object envelope prefix is the eight-byte ASCII value `JULYSES1`.

Do not reuse the same raw key across unrelated applications or security domains. Use a separate key reference per security domain and purpose. Legacy providers using `keys.resolve` must return a fresh disposable `Uint8Array`; JULYSES clears its working copy. This path is deprecated and must not be used for new production providers.

Web Crypto imports AES keys as non-extractable `CryptoKey` objects. JavaScript cannot guarantee physical zeroization of browser/engine-managed key material or plaintext copies. A native key provider backed by an OS keystore, TPM, Secure Enclave or HSM is preferred where available.

## KeyProvider

Preferred v0.6 contract:

- `resolveHandle({ keyRef, purpose, identity }) -> opaque provider handle`
- `create({ keyRef?, algorithm, purpose, extractable: false, metadata, identity }) -> { keyRef, metadata? }`
- Crypto providers implement `encryptWithKey` / `decryptWithKey` and, for streaming, `createStreamWithKey`.

Deprecated v0.5 compatibility:

- `resolve({ keyRef, purpose, identity }) -> disposable Uint8Array`

The raw-byte path is retained temporarily for compatibility only. New providers should never return key bytes to JULYSES. The Rust `KeyProvider` trait goes further: it exposes operations by opaque key reference and has no raw-key export method.
- `rotate({ keyRef, identity, ... })`
- `revoke({ keyRef, identity, ... })`
- `describe({ keyRef, identity })`
- `lock()` / `unlock()`

The provider owns key generation, persistence, wrapping, backup, rotation and revocation. `keyManagement.create()` only requests an AES-256-GCM key with `extractable: false`; it never returns key bytes. The included `createWebCryptoKeyProvider()` keeps non-extractable CryptoKeys in volatile memory only and is not a durable production keystore. A provider must reject attempts to export raw keys and must enforce its own access controls in addition to JULYSES policy checks.

## PolicyProvider

`authorize({ action, resource, identity, metadata })` must return `true` or `{ allow: true }` only for an explicit allow. Missing, malformed, timed-out or failed decisions must deny. Production policy adapters should be deterministic, auditable and fail closed.

## AuditProvider

`append(event)` should durably append records to a tamper-evident sink. JULYSES does not claim audit immutability merely because this callback exists. The host must protect audit integrity, access, retention and time source.

## Storage and transport adapters

Storage adapters persist only the envelopes passed to `put`. Transport adapters send only the protected packet passed to `send`. Adapter implementations must preserve byte fidelity, apply atomic writes where supported, validate destination identity and avoid logging plaintext or key material.

## Error and cancellation behavior

Providers should use stable error codes. On cancellation, lock or provider failure, operations must fail closed. Streaming sinks must stage writes and expose plaintext only after JULYSES calls `commit`; on failure they must discard staged plaintext in `abort`.

## Scope and limits

The Web Crypto provider is a concrete cryptographic implementation, but v0.7.0 is not a certified product. The Rust `EncryptedFileKeyProvider` is an encrypted software key catalogue under a caller-supplied master key; it is not a concrete OS keystore or hardware-backed adapter. The Rust `PskSessionProvider` protects traffic between peers with pre-provisioned shared keys, but is not a forward-secret handshake. There is no reviewed Noise/HPKE session key-agreement provider, concrete platform-native key store adapter, database driver, transport interceptor, formal verification or independent security audit in this release.
