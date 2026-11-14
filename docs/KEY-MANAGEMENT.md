# JULYSES v0.7.0 — key management model

## Key hierarchy

JULYSES defines logical key references rather than exposing keys to applications:

- **Root/KEK**: held by a platform key provider (OS keystore, TPM, Secure Enclave, HSM or an independently protected local vault).
- **DEK**: purpose-scoped AES-256-GCM data key used by the JULYSES CryptoProvider.
- **Key reference**: opaque identifier such as `vault/customer-records/current`; it is not key material.

The application passes a `keyRef`, not a raw key, to codec, storage, communication or streaming APIs.

## Key creation

```js
const key = await julyses.keyManagement.create({
  purpose: 'customer-record-encryption',
  metadata: { classification: 'confidential' }
});

// Store key.keyRef in application configuration, not the key bytes.
```

The key provider must create and retain the key. JULYSES requests `AES-256-GCM` and `extractable: false`. It will not fall back to an exportable key or a JavaScript-generated persistent master key.

## Rotation

A safe rotation implementation should:

1. Create a new key reference and mark it active for new writes.
2. Keep the previous key available for reads during migration.
3. Re-encrypt old objects in bounded batches with integrity verification.
4. Verify that no live object references the old key.
5. Revoke or retire the old key according to retention and recovery policy.

The provider must implement atomic active-key changes and preserve key-version metadata. JULYSES does not assume that `rotate()` transparently re-encrypts existing data.

## Revocation and recovery

Revocation must prevent new decrypt operations and must have an explicit recovery/retention policy. Key backups must be protected independently of data backups. Losing the only usable DEK or KEK may make ciphertext permanently unrecoverable. JULYSES must never create a hidden recovery key or escrow copy.

## Required provider safeguards

- Strong random key generation by a vetted cryptographic provider.
- Non-exportable keys where the platform supports them.
- Per-application, per-tenant and per-purpose authorization.
- Key versioning, lifecycle metadata and audit events.
- Rate limits and abuse controls for key resolution.
- Explicit recovery and revocation procedures.
- No key material in logs, exceptions, telemetry, URLs or persistent app settings.


## Rust KeyProvider v0.7

The Rust provider contract never returns raw key bytes. It supports key creation, HKDF-derived child keys, in-provider encryption/decryption, metadata-only inspection, rotation to a new key reference, authenticated wrapping/import and revocation. Wrapped key envelopes bind the original key reference and recovery context as AAD. See `docs/KEY-PROVIDER.md`.

`MemoryKeyProvider` is a volatile test/reference implementation only. It is not an OS keystore, is not persistent, and its lock operation is an access gate rather than guaranteed physical memory erasure.

`EncryptedFileKeyProvider` stores the catalogue encrypted with AES-256-GCM under a caller-supplied 256-bit master key. Use `NativeMasterKeySource` to connect an OS keystore for master-key retrieval. For a non-exportable TPM/HSM/CNG/Keychain key, implement `KeyProvider` directly so cryptographic operations remain behind the platform key handle. The file-backed provider has a single-writer-instance/process constraint and is not a hardware-backed key store.
