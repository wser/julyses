# Architecture decisions

## ADR-001: Application-independent core

JULYSES core does not import or understand host application, plugin, database, document, or storage APIs. Adapters are clients and live outside the core workspace crates.

## ADR-002: Local capability API, not a network service

The public contract is a narrow versioned request/response protocol. Browser uses a dedicated Worker. Native deployments use authenticated OS IPC. No HTTP server, TCP listener, remote backend, or telemetry is required.

## ADR-003: Context-bound encryption

Every encryption/decryption call requires a stable caller-controlled context identifier. It is authenticated as additional data, preventing valid ciphertext from being silently transplanted between application purposes. Context is not a user-visible label and must remain stable across restore/migration.

## ADR-004: New portable envelope

JULYSES v1 uses its own `JYSES` envelope. Existing product-specific formats are handled by optional migration adapters only. Core does not promise LDBX compatibility.
