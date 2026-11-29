# JULYSES ASAAI v0.10.4-dev — upstream source import manifest

## Provenance

- Product name: **JULYSES ASAAI**
- Upstream project/codename: **Unaileak**
- Source archive: `Unaileak-ASAAI-Web-v0.10.4-dev-source.zip`
- SHA-256: `d2233ac1f306f33f1526f45e21b056f59e3c480f3482b5f8e8732f459295cf06`
- Archive integrity: ZIP CRC test passed
- Archive contents: 89 files under the top-level `project/` directory
- Upstream Go module: `module unaileak` (preserved during import)
- Go language directive: `1.27.0`
- Required toolchain: `go1.27.4`
- Dependencies pinned upstream: `golang.org/x/crypto v0.59.0`, `golang.org/x/sys v0.50.0`

## Intended import mapping (temporary staging layout)

| Archive path | Staging repository path |
|---|---|
| `project/source/**` | `unaileak/source/**` |
| `project/packaging/**` | `unaileak/packaging/**` |
| `project/README-WEB.md` | `unaileak/README-WEB.md` |
| `project/README-LAUNCHERS.md` | `unaileak/README-LAUNCHERS.md` |
| `project/CHANGELOG-WEB.md` | `unaileak/CHANGELOG-WEB.md` |
| `project/BUILD-VERIFICATION.md` | `unaileak/UPSTREAM-BUILD-VERIFICATION.md` |

After import and initial verification, a separately reviewed structural migration will move the staged product to the canonical destination `products/asai/`. The target layout is documented in `docs/NAMING-AND-MIGRATION.md`.

## Current import status

The archive has been located in the working conversation files, its SHA-256 matches the pinned value, and its ZIP integrity test passes. The source tree has been inspected.

**The 89 archive files have not yet been committed into this GitHub branch.** The current branch contains only the integration scaffold. A successful scaffold CI run is not evidence that the application builds or passes tests.

The GitHub write connector accepts UTF-8 file content but does not provide a binary archive upload or a local-file-to-Git-blob transfer operation. Upload the archive through GitHub's web interface or another authenticated Git client before completing the source import.

## Naming and compatibility boundary

The public product name is JULYSES ASAAI. Unaileak is retained solely as the upstream source identity for this candidate and as a historical codename. Do not claim that the upstream Go module, binary names or API identifiers have already been renamed. Preserve them in the first import to keep provenance and avoid breaking compatibility.

## Security boundary

Keep the imported Go module isolated from the root Cargo workspace. Never commit signing keys, signing passwords, production data, customer documents, real personal data or secrets to this public repository.
