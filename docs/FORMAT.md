# JULYSES v0.6 data envelope formats

JULYSES currently supports more than one provider-specific envelope. They share the JULYSES API and authenticated-context contract, but are not interchangeable binary formats.

## Web Crypto object envelope — `JULYSES1`

| Field | Size | Description |
|---|---:|---|
| Magic | 8 bytes | ASCII `JULYSES1` |
| Nonce | 12 bytes | Fresh random AES-GCM nonce |
| Ciphertext + tag | variable | AES-256-GCM ciphertext with 16-byte tag |

AAD is `MAGIC || UTF8(context)`. The context is produced by JULYSES and binds API version, tenant, security domain, segment, purpose and resource. Decryption with a different context fails authentication.

## Web Crypto streaming frames — `JULYSES/STREAM/1`

The stream key and four-byte nonce prefix are derived with HKDF-SHA-256 using the 16-byte stream ID as salt and `JULYSES/STREAM/1 || contextPrefix` as HKDF info. Each 96-bit AES-GCM nonce is `noncePrefix || uint64_be(sequence)`. Each chunk authenticates its JULYSES resource context as AAD. A separately authenticated final manifest binds stream ID, chunk count, total byte count, tenant and security domain.

A stream ID must never be reused with the same master key and context. Each stream handle is one-way; do not use the same stream key/ID for bidirectional traffic. Create independent stream IDs and contexts for each direction.

## Rust password-derived envelope

The Rust core currently uses a separate `JYSES` v1 envelope with Argon2id v1.3 and AES-256-GCM. This envelope is not byte-compatible with `JULYSES1`, which uses a raw 32-byte key supplied by a KeyProvider. Do not assume interoperability or migrate data between these formats without an explicit, tested migration provider and cross-language test vectors.

## Metadata and limits

AAD authenticates the context but does not hide it from the host application. Storage keys, object names, sizes, timestamps and access patterns may remain visible. The Web Crypto provider does not encrypt storage metadata automatically. Applications requiring metadata confidentiality need a storage adapter that separately protects or maps those fields.
