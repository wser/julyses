# JULYSES threat model (v0.7.0)

## Assets
Plaintext, key material, key references, protected envelopes, application identity, tenant/security-domain identity, policy decisions, audit events and storage/transport metadata.

## Trust boundaries
1. Host application ↔ JULYSES module.
2. JULYSES SDK ↔ crypto provider.
3. JULYSES SDK ↔ key provider.
4. JULYSES SDK ↔ policy/audit providers.
5. Host/JULYSES ↔ storage adapter.
6. Host/JULYSES ↔ transport adapter.

## Security goals
- Confidentiality and tamper detection of protected payloads through authenticated encryption.
- Context separation between applications, tenants, segments, purposes and resources.
- Least-privilege authorization before sensitive operations.
- No mandatory remote service or listening network endpoint.
- Clear separation between JULYSES core logic and environment-specific adapters.

## Out of scope / limitations
- A malicious host process can inspect plaintext and memory passed to it; a module cannot isolate itself from its host without a separate hardware/process boundary.
- Payload encryption does not hide key names, filenames, sizes, timing, access patterns or storage metadata unless a specific adapter adds protection.
- Payload encryption is not a secure channel handshake and does not authenticate the sender by itself.
- TLS/transport authentication, endpoint security, OS isolation and key custody remain required.
- JavaScript garbage collection and WASM memory do not provide guaranteed physical zeroization of every copy.
- `UnsafeTestCryptoProvider` is intentionally insecure and test-only.


## v0.7 provider-specific considerations

- The Web Crypto provider uses AES-256-GCM and HKDF-SHA-256, but Web Crypto does not itself provide persistent platform key custody.
- Browser/JavaScript memory cannot guarantee physical zeroization of plaintext or imported CryptoKey material.
- The `JULYSES1` Web Crypto envelope and the Rust `JYSES` Argon2id envelope are distinct formats and are not interoperable without an explicit migration layer.
- Key-provider creation is a contract; no production OS keystore, TPM, Secure Enclave or HSM adapter is bundled.
- Session key agreement remains delegated to a reviewed provider.


## Native key store limitations in v0.7.0

- The encrypted file provider protects the key catalogue at rest only when its master key is protected separately. A master key stored beside the catalogue defeats this boundary.
- The provider assumes one writer process per file; concurrent multi-process writes can overwrite each other.
- `lock()` blocks API access but does not guarantee erasure of master key bytes from process memory.
- OS keystore, TPM, Secure Enclave and HSM adapters are not shipped.
- The PSK session provider does not provide forward secrecy or an on-wire authenticated handshake. Use TLS 1.3 or a reviewed Noise/HPKE provider for untrusted networks.
