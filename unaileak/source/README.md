# JULYSES ASAAI — upstream Go source staging

This directory is the temporary staging location for the standalone Go application **JULYSES ASAAI**.

The current candidate is upstream Unaileak v0.10.4-dev. Its source is deliberately not included in the current integration scaffold. Once the archive is accepted, import the contents of `project/source/` here, including its `go.mod`, `go.sum`, Go packages, documentation, scripts and build metadata.

Expected upstream module root after import:

```text
source/
├── go.mod
├── go.sum
├── cmd/
├── internal/
├── docs/
├── scripts/
├── tools/
└── Makefile
```

Keep all Go commands and module operations scoped to this directory. Do not move or merge the Go module manifest into the repository root or the JULYSES Core Cargo workspace.

**Compatibility rule:** upstream identifiers such as Go module path `unaileak`, command names, executable names, service identifiers and packaging labels must remain unchanged during the initial import. A later migration to JULYSES ASAAI naming requires an explicit identifier inventory, impact analysis, compatibility strategy, tests and a separate reviewed change. Do not perform broad search-and-replace.

The eventual canonical destination is `products/asai/source/`. This directory remains a temporary intake path until the archive has been imported and validated.
