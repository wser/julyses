# JULYSES universal security adapter — segment matrix (v0.6)

JULYSES is an embeddable module invoked by the host application. It is not a daemon, separate installation or remote service. Every concrete integration is an adapter that maps a platform's data boundary to the stable JULYSES API.

## Communication and data-transfer segments

The generic `communication.forSegment(name)` also permits application-defined segment names; the following are standard convenience facades.

| Category | Standard segments | API boundary |
|---|---|---|
| Web | `http`, `https`, `rest`, `graphql`, `webhook`, `websocket`, `webrtc`, `quic` | Request/response, frame and data-channel payloads |
| Network | `tcp`, `udp`, `dns` | Application payload before transport encoding; does not replace TLS/DTLS or protocol security |
| Inter-process | `ipc`, `unix-socket`, `named-pipe` | Process, worker and native bridge messages |
| RPC | `rpc`, `grpc`, `database-wire` | RPC request/response and database protocol payloads |
| Messaging | `queue`, `amqp`, `mqtt`, `kafka`, `events` | Publish/consume and event payloads |
| File transfer | `file-transfer`, `sftp`, `sync` | File chunks, synchronization and replication payloads |
| Messaging services | `email`, `smtp` | Message bodies and attachments before provider handoff |
| Device/physical links | `serial`, `bluetooth`, `nfc`, `usb` | Application-level payloads; link-layer security remains complementary |

`communication.segments.<name>` exposes `protect`, `unprotect`, `send` and `receive`. Concrete HTTP/WebSocket/gRPC/MQTT/etc. interceptors are separate integration packages and are not bundled into the security core. JULYSES payload encryption does not replace TLS, certificate validation, endpoint authentication, transport authorization or network-layer protections.

## Session and streaming segments

- `sessions.create/accept` delegates authenticated key establishment and session AEAD to a `SessionProvider`. The Rust `PskSessionProvider` is available only where peers already share a provisioned root key; it derives separate directional keys and enforces sequence/replay checks, but has no forward secrecy. General network use requires a reviewed Noise/HPKE provider and trusted peer identity validation.
- `streaming.seal/open` handles large data as independently authenticated chunks and a final manifest. Streaming decryption requires a transactional sink; plaintext remains staged until the entire stream is authenticated and committed.
- Session and streaming cryptography are separate: the session provider protects live peer communication, while the stream provider derives per-stream subkeys with HKDF and uses sequence-bound AES-GCM nonces.

## Storage segments

`storage.forType(type, adapter, config)` standardizes these storage categories:

| Group | Types |
|---|---|
| Basic data | `key-value`, `blob`, `object`, `document`, `record`, `file`, `attachment` |
| Database | `database-field`, `database-row`, `database-column`, `database-table`, `database-page`, `database-index` |
| Filesystem/object metadata | `filesystem`, `filesystem-metadata`, `object-metadata` |
| Performance and search | `cache`, `search-index`, `vector`, `memory`, `temporary` |
| Messaging and operations | `queue`, `message`, `event`, `log`, `config`, `secret`, `session-state` |
| Resilience | `backup`, `backup-manifest`, `backup-chunk`, `snapshot`, `archive` |

These are segment labels and adapter contracts, not native drivers. A concrete adapter is still required for SQLite, PostgreSQL, MongoDB, Redis, S3-compatible object stores, local filesystems, browser file handles, etc. JULYSES encrypts values/payloads, not arbitrary storage engines or all metadata. Names, sizes, timestamps, indexes and access patterns can remain visible unless the adapter explicitly protects them. Searchable encryption is not promised.

## Processing and security controls

- `processing.transform` performs authenticated decrypt-transform-encrypt using a caller-provided local transform callback. The callback receives plaintext and must not log or persist it outside the intended protected destination.
- `codec` provides general authenticated encryption/decryption and JSON convenience methods.
- `keyManagement` delegates key resolution, rotation, revocation and description to an injected key provider.
- `access` requires an explicit allow decision; deny is the default.
- `integrity` delegates digest/signature operations to vetted providers.
- `audit` delegates to a tamper-evident append-only sink.
- `lifecycle.lock` invalidates active sessions and asks providers to clear transient state.

## Security boundaries and limitations

- A host process that controls JULYSES memory can inspect plaintext while an operation is in progress. In-process modules are not a process isolation boundary.
- JavaScript/WASM memory wiping is best-effort; it is not a guarantee of physical erasure.
- Secure key establishment, endpoint identity, persistent anti-replay, tamper-evident audit, storage transactions and provider-specific authorization require production adapters and validation.
- All cryptographic provider code must be compiled, tested against fixed vectors, fuzzed and independently reviewed before production use.
