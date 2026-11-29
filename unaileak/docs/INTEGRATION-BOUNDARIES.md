# JULYSES Core / JULYSES ASAAI integration boundaries

## Purpose

Define the repository and runtime boundaries for hosting JULYSES ASAAI alongside JULYSES Core without coupling their build systems, release processes or security assumptions.

## Product boundaries

- **JULYSES** is the umbrella platform and shared architectural namespace.
- **JULYSES Core** is the embeddable security engine implemented through Rust, WASM and its JavaScript SDK.
- **JULYSES ASAAI** is the standalone Go application for AI security assessment, assurance and gateway workflows.
- The current ASAAI source candidate originated as **Unaileak v0.10.4-dev**. Unaileak is a historical/upstream identifier, not the canonical product name.
- The current `unaileak/` directory is temporary intake staging. The intended canonical destination is `products/asai/`.

## Repository boundary

- Keep JULYSES Core in its existing root Cargo workspace and SDK locations during this incremental migration.
- Keep the ASAAI Go module rooted in its own product directory; its eventual canonical root is `products/asai/source/`.
- The root `Cargo.toml` must not list the ASAAI Go module or any Go-related build integration.
- JULYSES ASAAI must not import JULYSES Core Rust crates or the JULYSES JavaScript SDK unless a future, separately reviewed architecture decision explicitly authorizes that dependency.
- Do not claim that a JULYSES Core ↔ ASAAI integration exists until an interface, threat model, implementation and integration tests have been reviewed.

## CI boundary

- The dedicated ASAAI workflow owns Go validation. Its current workflow filename and path are transitional and will be renamed with the staging directory in a separate structural commit.
- The JULYSES Rust/SDK workflow ignores changes limited to the temporary ASAAI staging area and its workflow.
- JULYSES Core workflows remain active when a commit also modifies Core-owned paths.
- CI permissions remain read-only unless a narrowly scoped future task requires otherwise.

## Secrets and public repository handling

Never commit release private keys, signing passwords, access tokens, confidential customer material, production vaults, real personal data or unredacted incident evidence.

Pull-request CI must not receive release-signing secrets. Release signing must be a separate, explicitly authorized process using protected GitHub Environments or an external signing host and a key stored outside the source tree.

## Import and acceptance

The v0.10.4-dev archive is an upstream development candidate. Its source-level security review does not prove that the application builds or passes tests. After import, CI must execute the pinned Go toolchain and the checks described in the upstream release pipeline. No production-readiness or independent-assurance claim is implied by successful CI alone.
