# JULYSES native adapter

The Rust `julyses-core` crate is designed to be linked directly into a host application. v0.7.0 includes `EncryptedFileKeyProvider`, an encrypted persistent key catalogue protected by a caller-supplied master key, and the `NativeMasterKeySource` contract for an OS-keystore adapter. It does not start a daemon, create a network listener or require a separate installation.

For Windows, macOS and Linux, implement `NativeMasterKeySource` using the platform keystore when using the encrypted file catalogue. For non-exportable TPM/CNG/Secure Enclave/HSM keys, implement `KeyProvider` directly so the key operations remain inside the platform provider. No concrete OS adapter is shipped yet.

The Rust `PskSessionProvider` and `SecurePacket` can be linked directly for already-provisioned peers, but the PSK design is not a general handshake and does not provide forward secrecy. Use TLS 1.3 or a reviewed Noise/HPKE implementation for untrusted networks.

A separate Native Broker/CLI/Tauri client may be built later, but it is not part of this module-first architecture and is not required for embedding JULYSES.
