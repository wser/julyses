# Unaileak integration scaffold — build verification

**Status: SCAFFOLD ONLY / APPLICATION SOURCE NOT IMPORTED / NO APPLICATION BUILD CLAIMED.**

## Completed in this branch

- Created a dedicated Unaileak directory boundary.
- Added import instructions and documented separation from the JULYSES Cargo workspace.
- Added a dedicated GitHub Actions workflow.
- Configured the existing JULYSES Rust/SDK workflow to ignore Unaileak-only changes.
- Kept CI permissions read-only and did not add release secrets or signing credentials.

## Not performed

- The v0.10.4-dev source archive has been checksum-verified and inspected, but its 89 files have not yet been committed into this branch.
- No `go.mod` or `go.sum` has been added.
- No Go tests, race tests, fuzz tests, vulnerability scans, cross-builds or reproducibility checks have been executed by this scaffold.
- No SBOM, release binaries or signatures have been generated.
- No production-readiness assessment has been made.

## Next acceptance gate

After explicit approval and import of the v0.10.4 source into `unaileak/source/`, the dedicated CI will activate the Go validation job. It is expected to use Go 1.27.4 and the project's pinned govulncheck version. Release signing remains outside pull-request CI and requires a separately controlled signing process.
