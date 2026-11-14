# JULYSES v0.7.0 — native security core

## Native key custody contract

`KeyProvider` is the stable provider boundary. Implementations must keep key material inside the provider and expose only references and cryptographic operations. `NativeMasterKeySource` is a convenience contract for a platform adapter that supplies a 256-bit master key to `EncryptedFileKeyProvider`. If the platform can perform operations with non-exportable keys (TPM/HSM/CNG/Keychain Secure Enclave), implement `KeyProvider` directly rather than returning raw key bytes through `NativeMasterKeySource`.

## EncryptedFileKeyProvider

The portable native provider persists a compact key catalogue encrypted with AES-256-GCM. Its master key is supplied by the caller and is never written to the key-store file. The file format is `JKS1 || nonce(12) || ciphertext+tag`; AAD binds the store namespace. Key records are serialized in deterministic order, the plaintext snapshot uses zeroizing buffers, and writes use a temporary file, `fsync`, and rename. On Unix, the temporary file is created with mode `0600`. Windows replacement currently removes the old file before rename and is therefore not crash-atomic.

**Important operational constraints:** the master key must be generated and stored by an OS keystore adapter or hardware-backed provider; do not hard-code it, store it beside the vault, or derive it from a weak password without a reviewed KDF policy. The current file provider does not implement cross-process file locking; use one provider instance as the sole writer for each key-store file; do not open the same file concurrently through another instance or process. `lock()` blocks provider calls but does not guarantee physical removal of the master key from process memory. The encrypted file is protected at rest, not against a compromised host process. Restoring an older valid key-store file is not detected (no monotonic rollback counter is implemented), so backup/restore must be controlled by a trusted host policy. Store the file in a private, trusted directory and do not allow untrusted users to replace it.

## Key envelopes

New provider ciphertexts use `JYK2`. AAD binds key reference, key purpose, and caller context. `JYK1` remains readable for v0.6 compatibility using its legacy AAD layout. Legacy v0.6 wrapped-key envelopes can also be imported using the original key reference and recovery context. New wrapped-key envelopes use `JWK2`, carry the original key reference and purpose, and authenticate both metadata fields plus the caller context. A key can be re-imported under a new local reference without changing the authenticated source metadata. Only keys whose purpose is `key-wrapping` may wrap/import keys.

## Native session core

`PskSessionProvider` is a deterministic session-key derivation provider for peers provisioned with the same 256-bit root key. Root key purpose must be `session-root` or `pre-shared-session-root`. It derives independent `i2r` and `r2i` keys, binds tenant, security domain, identities, session ID, direction and sequence into AAD, rejects replay/out-of-order packets, and revokes derived keys on close. `SecurePacket::encode/decode` provides bounded `JSP1` transport framing; decode validates framing only, and `unprotect` performs cryptographic authentication.

This is **not** a general network handshake and does not provide forward secrecy. Peers must provision the same root key and agree on session parameters out of band. Do not use this provider over an untrusted network as a replacement for TLS 1.3 or a reviewed Noise/HPKE protocol. A forward-secret authenticated session provider remains a separate milestone.

## Embedding example

```rust
use julyses_core::{EncryptedFileKeyProvider, NativeMasterKeySource};

// Implement this adapter with the host OS keystore. The returned buffer is
// zeroizing and must never be written beside the JULYSES key-store file.
struct HostOsKeyStore;
impl NativeMasterKeySource for HostOsKeyStore {
    fn get_or_create_master_key(
        &self,
        namespace: &str,
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, julyses_core::Error> {
        // Delegate to the OS keystore; this placeholder intentionally has no
        // software fallback or embedded master key.
        todo!("connect the platform keystore")
    }
}

let provider = EncryptedFileKeyProvider::open_with_master_key_source(
    "./private/julyses-keys.jks",
    &HostOsKeyStore,
    "com.example.application/key-catalogue",
    b"tenant-a/security-domain-1",
)?;
```

## Platform adapter guidance

- Windows: DPAPI may protect a vault master key at rest; CNG key handles are preferred for non-exportable key operations.
- macOS: Keychain can protect the vault master key; Secure Enclave capabilities vary by key type and operation.
- Linux: Secret Service can protect a vault master key; TPM2-backed operations require a direct `KeyProvider` implementation.
- HSM: implement `KeyProvider` against native key handles and never export key bytes.

No concrete Windows, macOS, Linux, TPM or HSM adapter is included in v0.7.0. These are adapter contracts/guidance, not claimed integrations.
