# JULYSES ASAAI — integration staging area

**Product:** JULYSES ASAAI (AI Security Assessment & Assurance Inspector)  
**Platform:** JULYSES  
**Upstream candidate:** Unaileak v0.10.4-dev (historical source/archive identity)  
**Status:** integration scaffold only; the upstream source archive is checksum-verified but its 89 files have not yet been committed.

JULYSES is the umbrella platform. **JULYSES Core** is the embeddable Rust/WASM/JavaScript security engine. **JULYSES ASAAI** is the standalone Go application for AI security assessment, assurance and gateway workflows. They are separate components with independent build systems, dependency graphs, tests and release versions.

This directory is a **temporary intake/staging location** retained for continuity with the already-created integration branch and import helper. The intended canonical monorepo destination is `products/asai/`; the staging directory will be migrated there as a separately reviewed structural change. Do not treat `unaileak/` as the product's permanent public namespace.

## Current contents

- `source/`: staging location for the upstream Go module; source is not yet imported.
- `docs/`: integration boundaries and import/verification guidance.
- `packaging/`: staging location for platform packaging and release scripts.
- `BUILD-VERIFICATION.md`: current verification status and remaining acceptance gates.
- `inbox/`: temporary archive intake point.

## Import rule

The supplied archive is named `Unaileak-ASAAI-Web-v0.10.4-dev-source.zip`. Preserve this exact filename and checksum as provenance. Import its `project/source/**` and `project/packaging/**` contents into the staging paths described in [IMPORT-MANIFEST.md](source/IMPORT-MANIFEST.md). Do not add the upstream `project/` directory as an extra nesting level.

The upstream Go module currently declares `module unaileak`, and its command paths and packaging metadata use the Unaileak name. **Do not silently rewrite these identifiers during archive import.** They are retained for source integrity and compatibility until a dedicated JULYSES ASAAI migration has inventory, tests, compatibility aliases where needed, and an approved cutover plan.

Do not add this Go module to the root `Cargo.toml` or JULYSES Cargo workspace. No JULYSES Core dependency or runtime integration is present in this candidate.

## CI

The independent workflow is [JULYSES ASAAI CI](../.github/workflows/unaileak.yml). Its current file path and workflow triggers retain the staging directory name. The existing JULYSES Rust/SDK workflow ignores commits limited to this staging area and its workflow; it still runs when JULYSES Core files also change.

## Versioning

Use product-specific tags such as `julyses-asai-v0.10.4-dev` after the product namespace migration. Preserve the upstream version `v0.10.4-dev` in source provenance. Do not reuse JULYSES Core release tags.

## Import the verified source archive

The checksum-verifying helper is currently named `unaileak/scripts/import-unaileak-v0.10.4.sh` for continuity with the staging branch. From a local clone of this branch, run:

```bash
bash unaileak/scripts/import-unaileak-v0.10.4.sh /path/to/Unaileak-ASAAI-Web-v0.10.4-dev-source.zip
```

The helper verifies the expected SHA-256, rejects archive paths outside the expected `project/` root, checks the upstream Go module identity and entry points, and copies source and packaging files into the staging directories. It does not stage, commit, or push changes; review the resulting diff before committing.

See [the platform naming and migration policy](../docs/NAMING-AND-MIGRATION.md) before changing any public identifier.
