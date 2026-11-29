# Unaileak source import point

This directory is reserved for the standalone Unaileak Go module.

The application source is deliberately not included in the current integration scaffold. Once approved, import the contents of the uploaded `project/source/` directory here, including its `go.mod`, `go.sum`, Go packages, documentation, scripts and build metadata.

Expected module root after import:

```text
unaileak/source/
├── go.mod
├── go.sum
├── cmd/
├── internal/
├── docs/
├── scripts/
├── tools/
└── Makefile
```

Keep all Go commands and module operations scoped to this directory. Do not move or merge the Go module manifest into the repository root.
