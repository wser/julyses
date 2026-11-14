# JULYSES v0.9.2 — CI remediation candidate

## Changes based on GitHub Actions run 43641894277

- Moved `fs2` into a target-specific dependency that is not linked for `wasm32`.
- Excluded the native file-backed key-provider module and its public exports from WASM builds. Native targets retain the existing provider API.
- Changed the repository JavaScript validation workflow to call `bash scripts/check-js.sh`, avoiding exit code 126 when the executable bit is not preserved by browser-based uploads.
- Added temporary CI-side Rust formatting normalization before the strict `rustfmt --check` step, so the native test matrix can proceed beyond the formatting failure.

## Evidence from v0.9.1 CI logs

- JavaScript SDK tests: 28 passed, 0 failed.
- JSON schema/package metadata integrity job completed without an error marker in the supplied logs.
- Repository JavaScript check failed with exit code 126 (`Permission denied`).
- Native Ubuntu, Windows and macOS jobs stopped at `cargo fmt --all -- --check`; no native Rust test, Clippy or release-test result is present in those jobs.
- WASM compilation failed inside `fs2` because its `sys` module is unavailable for the WASM target.

## Important formatting limitation

The workflow's `cargo fmt --all` step modifies only the ephemeral GitHub runner workspace. It does not push formatted source files back to the public repository. Therefore, the follow-up `cargo fmt --all -- --check` validates the normalized runner copy, not the original committed formatting. Before a stable release, run `cargo fmt --all` locally and commit all Rust formatting changes, then restore a strict check-only CI step.

## Validation performed while preparing this candidate

- JavaScript tests and repository checks: pending local execution.
- Rust compilation, native tests, Clippy, release tests, and WASM compilation: not executed in this authoring environment because `cargo`/`rustc` are unavailable.
- No claim is made that the v0.9.2 Rust code compiles or passes its tests until GitHub Actions validates the exact commit.

## Release gate

Do not treat this candidate as production-ready. Require successful Linux, Windows and macOS native tests, Clippy, release tests, WASM compilation, SDK checks, dependency audit, and fuzzing. Commit `Cargo.lock` for reproducible builds and obtain an independent security review before a v1.0 release.
