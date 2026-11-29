# Unaileak — isolated integration area

**Integration target:** Unaileak v0.10.4-dev  
**Status:** scaffold committed; v0.10.4-dev source archive located and checksum-verified, but its 89 files are not yet committed. See [IMPORT-MANIFEST.md](source/IMPORT-MANIFEST.md).

This directory is intentionally independent from the JULYSES Rust workspace. Unaileak is a standalone Go application and must remain a separately versioned project with its own module, dependency graph, tests, build pipeline and release artifacts.

## Current contents

- `source/`: reserved for the Unaileak Go module. Application source is intentionally absent from this scaffold.
- `docs/`: integration boundary and import/verification guidance.
- `packaging/`: reserved for platform packaging and release scripts.
- `BUILD-VERIFICATION.md`: records what this scaffold does and does not verify.

## Import rule

When the v0.10.4 source is approved for import, copy the contents of the uploaded archive's `project/source/` into `unaileak/source/`, and the contents of `project/packaging/` into `unaileak/packaging/`. Do not copy the outer `project/` directory as an additional nesting level.

Keep the Go module at `unaileak/source/go.mod`. Do not add Unaileak to the root `Cargo.toml`, do not add it to the JULYSES Cargo workspace, and do not make it depend on JULYSES crates or SDK packages as part of this integration.

## CI

The independent workflow is [Unaileak CI](../.github/workflows/unaileak.yml). It runs for changes under `unaileak/` and its own workflow file. Until `source/go.mod` is imported, it validates the scaffold and explicitly skips application build/test jobs.

The existing JULYSES Rust and SDK workflow ignores commits that change only `unaileak/` and the Unaileak workflow file. It still runs if a commit also changes JULYSES files.

## Versioning

Use Unaileak-specific tags, for example `unaileak-v0.10.4-dev`. Do not reuse JULYSES release tags.

## Import the verified source archive

A checksum-verifying helper is available at `unaileak/scripts/import-unaileak-v0.10.4.sh`. From a local clone of this branch, run:

```bash
bash unaileak/scripts/import-unaileak-v0.10.4.sh /path/to/Unaileak-ASAAI-Web-v0.10.4-dev-source.zip
```

The helper verifies the expected SHA-256, rejects archive paths outside the expected `project/` root, checks the Go module identity and entry points, and copies source and packaging files into the isolated project directories. It does not stage, commit, or push changes; review the resulting diff before committing.
