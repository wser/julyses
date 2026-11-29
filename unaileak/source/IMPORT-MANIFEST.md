# Unaileak v0.10.4-dev source import manifest

- Source archive: `Unaileak-ASAAI-Web-v0.10.4-dev-source.zip`
- SHA-256: `d2233ac1f306f33f1526f45e21b056f59e3c480f3482b5f8e8732f459295cf06`
- Archive integrity: verified with ZIP CRC test
- Archive contents: 89 files under the top-level `project/` directory
- Go module: `module unaileak`
- Go language directive: `1.27.0`
- Required toolchain: `go1.27.4`
- Dependencies pinned in source: `golang.org/x/crypto v0.59.0`, `golang.org/x/sys v0.50.0`

## Intended import mapping

| Archive path | Repository path |
|---|---|
| `project/source/**` | `unaileak/source/**` |
| `project/packaging/**` | `unaileak/packaging/**` |
| `project/README-WEB.md` | `unaileak/README-WEB.md` |
| `project/README-LAUNCHERS.md` | `unaileak/README-LAUNCHERS.md` |
| `project/CHANGELOG-WEB.md` | `unaileak/CHANGELOG-WEB.md` |
| `project/BUILD-VERIFICATION.md` | `unaileak/UPSTREAM-BUILD-VERIFICATION.md` |

## Current import status

The archive has been located in the working conversation files, its SHA-256 matches the supplied checksum file, and its ZIP integrity test passes. The source tree has been inspected.

**The 89 archive files have not yet been committed into this GitHub branch.** The current integration branch still contains the scaffold placeholders. Do not interpret the successful scaffold CI as a successful application build.

The GitHub write connector available for this operation accepts UTF-8 file content but does not provide a binary archive upload or a local-file-to-Git-blob transfer operation. The archive therefore needs to be uploaded through GitHub's web interface or another authenticated Git client before the source import can be completed.

## Security boundary

Keep the imported Go module at `unaileak/source/go.mod`. Do not add Unaileak to the root Cargo workspace. Do not add signing keys, signing passwords, production data or secrets to this public repository.
