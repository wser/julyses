# JULYSES API and wire protocol

JULYSES is an embeddable module. The host application calls its local in-process SDK; the module itself does not listen on HTTP/TCP and does not require a separately installed daemon.

## Public SDK protocol

The JS SDK exports `createJULYSES()` and API families for codec, communication, sessions, streaming, storage, processing, key management, access policy, integrity, audit and lifecycle. See `API-REFERENCE.md` for the complete contracts and `SEGMENT-MATRIX.md` for common integration segments.

## Optional browser Worker bridge

The browser Worker bridge uses the message envelope:

```json
{
  "protocol": "JULYSES/1",
  "id": "request-id",
  "operation": "ENCRYPT | DECRYPT | CREATE_STREAM | STREAM_ENCRYPT | STREAM_DECRYPT | CLOSE_STREAM | LOCK"
}
```

Response:

```json
{
  "protocol": "JULYSES/1",
  "id": "request-id",
  "ok": true,
  "result": "binary result"
}
```

The Worker bridge is an optional runtime adapter for the WASM crypto provider. It is not the entire JULYSES SDK protocol. Browser apps can import the WASM provider directly when Worker isolation is not required, or provide another audited native provider.

## Context binding

The crypto provider authenticates a canonical context tuple containing protocol version, tenant, shared security domain, segment, purpose and resource identifier. The same tuple is required to decrypt. Context identifiers must be stable, machine-generated identifiers; do not use mutable display names.

## Security requirements

- Production crypto provider must be the JULYSES Rust/WASM/native core; never use `UnsafeTestCryptoProvider`.
- A policy provider is mandatory and must default-deny.
- Preferred key-provider contract uses opaque handles (`resolveHandle`) and provider-side crypto operations. The raw-byte `resolve` compatibility path is deprecated; new providers must not expose key bytes to JULYSES.
- The host remains responsible for authenticated transport, peer identity, TLS and endpoint validation. The v0.4 session facade has an in-memory replay window; persistent anti-replay state and production SessionProvider cryptography remain future validation/integration work.
- No arbitrary filesystem, shell, SQL, or plugin execution is exposed by JULYSES APIs.
