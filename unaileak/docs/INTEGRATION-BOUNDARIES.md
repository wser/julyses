# Unaileak / JULYSES integration boundaries

## Purpose

Define repository boundaries for hosting Unaileak alongside JULYSES without coupling their build systems, release processes or security assumptions.

## Repository boundary

- Unaileak lives under `unaileak/`.
- Its Go module root is `unaileak/source/`.
- JULYSES remains in the root Cargo workspace and existing SDK directories.
- The root `Cargo.toml` must not list Unaileak or any Go-related build integration.
- Unaileak must not import JULYSES Rust crates or the JULYSES JavaScript SDK unless a future, separately reviewed architecture decision explicitly authorizes that dependency.

## CI boundary

- `.github/workflows/unaileak.yml` owns Unaileak validation.
- `.github/workflows/rust.yml` ignores changes limited to `unaileak/**` and the Unaileak workflow.
- JULYSES workflows remain active when a commit also modifies JULYSES-owned paths.
- Both workflows use read-only repository permissions unless a narrowly scoped future task requires otherwise.

## Secrets and public repository handling

Never commit release private keys, signing passwords, access tokens, confidential customer material, production vaults, real personal data or unredacted incident evidence.

Pull-request CI must not receive release-signing secrets. Release signing must be a separate, explicitly authorized process using protected GitHub Environments or an external signing host and a key stored outside the source tree.

## Import and acceptance

The v0.10.4 source archive is a development candidate. Its source-level security review does not prove that the application builds or passes tests. After import, CI must execute the pinned Go toolchain and the checks described in the source release pipeline. No production-readiness or independent-assurance claim is implied by successful CI alone.
