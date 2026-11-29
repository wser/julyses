# JULYSES naming and monorepo migration policy

**Status:** approved product nomenclature  
**Scope:** JULYSES Core, JULYSES ASAAI and the shared monorepo

## 1. Canonical product hierarchy

| Level | Canonical name | Meaning |
|---|---|---|
| Platform / umbrella | **JULYSES** | The overall platform and repository namespace |
| Security engine | **JULYSES Core** | Embeddable, application-agnostic security engine implemented in Rust/WASM with a JavaScript SDK |
| AI security product | **JULYSES ASAAI** | AI Security Assessment & Assurance Inspector; standalone Go application |
| AI gateway | **JULYSES ASAAI Gateway** | Gateway capability within the ASAAI product; not a separate product unless a later architecture decision says otherwise |

Use these names consistently in new architecture documents, requirements, issue titles, diagrams, release notes and user-facing descriptions.

## 2. Historical and upstream identifiers

**Unaileak** is retained as the historical/upstream identity of the source candidate currently being integrated (Unaileak v0.10.4-dev). It is not the canonical product name going forward.

The source archive filename, archive checksum, upstream Go module path (`module unaileak`), command paths, executable names, adapter identifiers, API identifiers and package metadata are provenance/compatibility-sensitive. They must not be silently renamed during initial import. Preserve them until an explicit migration plan covers:

1. complete inventory of externally visible and persisted identifiers;
2. impact analysis for imports, scripts, installers, launchers, configuration, vaults, backups, API clients and automation;
3. compatibility aliases or a documented breaking-change policy;
4. migration tooling and rollback procedure where persisted data is affected;
5. automated tests and release notes;
6. an independently reviewed cutover commit.

New documentation should use JULYSES ASAAI as the product name and mention Unaileak only when describing source provenance, historical naming or an unchanged upstream identifier.

## 3. Independent component boundaries

JULYSES Core and JULYSES ASAAI are separate software components:

- Core retains its Rust/Cargo and JavaScript SDK build/test pipelines.
- ASAAI retains its Go module, Go dependency graph, tests, packaging and release pipeline.
- ASAAI is not a Cargo workspace member.
- Do not introduce a runtime dependency between Core and ASAAI by implication. An integration requires an explicit interface contract, threat model, implementation, security review and integration tests.
- Version the components independently. Example: JULYSES Core `0.9.2`; JULYSES ASAAI `0.10.4-dev`. Do not reuse tags across components.

## 4. Target monorepo layout

The target organization is:

```text
julyses/
├── crates/                    # Existing Rust crates; retain until reviewed move
│   ├── julyses-core/
│   └── julyses-wasm/
├── sdk/
│   └── javascript/            # Existing JS SDK; retain until reviewed move
├── products/
│   └── asai/
│       ├── source/             # Independent Go module root
│       ├── packaging/
│       ├── docs/
│       └── BUILD-VERIFICATION.md
├── integrations/              # Explicit adapters/contracts between components
├── security/                  # Shared threat models, policies and security evidence
├── docs/                      # Platform architecture and development standards
└── .github/workflows/         # Component-specific CI workflows
```

This is a target layout, not a claim that all directories already exist. The existing Core paths `crates/` and `sdk/` are preserved in the first phase to avoid unnecessary churn. Any future move of Core paths must be isolated, tested and reviewed.

## 5. Migration sequence

### Phase A — nomenclature and documentation (current)
- Adopt JULYSES / JULYSES Core / JULYSES ASAAI in new documentation.
- Record Unaileak as upstream/historical identity.
- Preserve all source archive bytes and compatibility-sensitive identifiers.
- Keep the current `unaileak/` directory as temporary intake staging only.

### Phase B — source intake and verification
- Upload the exact checksum-pinned archive.
- Import the source without broad renaming.
- Review the complete source diff.
- Run the ASAAI Go validation pipeline and record its evidence.
- Resolve security and build findings before accepting the candidate.

### Phase C — canonical product directory
- Move the verified staging tree from `unaileak/` to `products/asai/`.
- Rename workflow and helper paths to ASAAI terminology.
- Update path filters, CI working directories, documentation links and build artifact labels.
- Keep the upstream module and binary names unchanged in this phase unless the compatibility review explicitly approves otherwise.

### Phase D — identifier migration (separate decision)
- Inventory and assess module, executable, package, API, service, configuration and persisted-data identifiers.
- Decide which identifiers should become `julyses-asai` and which must remain compatible.
- Implement aliases/migrations, tests, rollback and release notes.
- Execute as a separate reviewed change; never combine it with the initial archive import.

### Phase E — optional Core integration
- Define a versioned contract between JULYSES Core and JULYSES ASAAI.
- Specify trust boundaries, key/session ownership, data flows, failure modes and audit semantics.
- Implement and test only after security architecture approval.

## 6. Documentation and code style

- Product names: `JULYSES`, `JULYSES Core`, `JULYSES ASAAI`, `JULYSES ASAAI Gateway`.
- Repository and product folder: lowercase `julyses`, `products/asai`.
- Rust crate names: retain `julyses-core`, `julyses-wasm`.
- JavaScript package: retain `julyses-module-sdk` unless separately versioned migration is approved.
- Go module: currently upstream `unaileak`; do not represent it as renamed.
- Avoid using “Unaileak” as the product heading or product brand in new documents.

## 7. Release and assurance claims

A successful CI run proves only the checks actually executed by that workflow on that commit. It does not by itself establish production readiness, certification, independent assurance or a completed Core↔ASAAI integration. Component-specific evidence and release approvals must remain traceable.
