# Free cross-platform Rust testing for JULYSES

## Recommended: GitHub Actions

For a public GitHub repository, standard GitHub-hosted Linux, Windows, and macOS runners are free and unlimited for public repositories. The workflow in `.github/workflows/rust.yml` runs the native test matrix on all three operating systems, runs rustfmt and Clippy, tests release builds, checks the WASM target, and runs the JavaScript SDK tests.

For a private repository, GitHub Free currently lists 2,000 Actions minutes per month; runner multipliers and billing rules can affect how much of the matrix fits into that allowance, so check the current billing page before enabling frequent matrices. Avoid committing credentials or production secrets to CI. The current JULYSES workflows require no secrets.

## Alternative: GitLab.com Free

GitLab.com Free currently lists 400 shared-runner compute minutes per month. It is useful for occasional verification, but a three-OS matrix can consume the allowance quickly. A self-managed runner avoids shared-runner minute consumption but requires hardware/VMs for each operating system.

## What CI can and cannot prove

CI proves that the exact commit built and its automated tests passed on the listed runners. It does not prove cryptographic correctness, absence of side channels, secure key custody, or resistance to a compromised build environment. Keep independent review and fuzzing as separate release gates.

## Local commands

```bash
cargo fmt --all -- --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --release
cargo check -p julyses-wasm --target wasm32-unknown-unknown

# Optional fuzzing (requires nightly + cargo-fuzz)
cargo +nightly fuzz run --manifest-path fuzz/Cargo.toml secure_packet_decode -- -max_total_time=60
cargo +nightly fuzz run --manifest-path fuzz/Cargo.toml envelope_inspect -- -max_total_time=60
```
