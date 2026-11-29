# JULYSES ASAAI integration scaffold — build verification

**Status: SCAFFOLD ONLY / UPSTREAM APPLICATION SOURCE NOT IMPORTED / NO APPLICATION BUILD CLAIMED.**

## Completed in this branch

- Created a dedicated temporary staging boundary for JULYSES ASAAI.
- Documented the product naming policy and separation from the JULYSES Core Cargo workspace.
- Added a dedicated GitHub Actions workflow for ASAAI validation.
- Configured the existing JULYSES Rust/SDK workflow to ignore ASAAI-staging-only changes.
- Kept CI permissions read-only and did not add release secrets or signing credentials.
- Pinned the upstream archive checksum and documented the import procedure.

## Not performed

- The upstream Unaileak v0.10.4-dev source archive has been checksum-verified and inspected, but its 89 files have not yet been committed into this branch.
- No `go.mod` or `go.sum` has been added to the repository.
- No Go tests, race tests, fuzz tests, vulnerability scans, cross-builds or reproducibility checks have been executed by this scaffold.
- No SBOM, release binaries or signatures have been generated.
- No production-readiness assessment has been made.
- No JULYSES Core integration has been implemented or tested.
- No upstream Go module, executable or API identifiers have been renamed.

## Next acceptance gates

1. Upload and verify the exact upstream archive.
2. Import its source into the temporary staging directory and review the full diff.
3. Run the dedicated ASAAI CI using Go 1.27.4 and the project's pinned govulncheck version.
4. Review test, vulnerability, sandbox and cross-build evidence; resolve findings before accepting the source.
5. Move the validated staging tree to `products/asai/` in a separate structural commit and update workflow paths.
6. Plan and test any later public identifier migration independently from the source import.

Release signing remains outside pull-request CI and requires a separately controlled signing process. Successful CI is not a production certification.
