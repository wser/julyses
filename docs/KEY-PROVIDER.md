# JULYSES Key Provider — v0.7.0

The Rust `KeyProvider` contract is the native key-custody boundary. It supports opaque key references, key creation, HKDF derivation, rotation, authenticated wrapping/import, encrypt/decrypt, metadata, revocation and lock gating. Raw key export is not part of the contract.

`MemoryKeyProvider` is volatile and intended only for tests and short-lived prototypes. `EncryptedFileKeyProvider` persists an encrypted catalogue under a caller-supplied 256-bit master key. The master key must come from an external OS keystore or hardware-backed adapter. The portable file provider is not a replacement for a non-exportable OS/TPM/HSM key handle.

New ciphertext envelopes use `JYK2`; AAD binds the key reference, key purpose and application-supplied context. `JYK1` remains decryptable for v0.6 compatibility, and legacy v0.6 wrapped-key envelopes can be imported using their original key reference and recovery context. Wrapped-key envelopes created by v0.7 use `JWK2` and bind original reference, purpose and caller context. A wrapping key must have purpose `key-wrapping`.

See `NATIVE-CORE.md` for persistence guarantees and limitations.
