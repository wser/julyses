# JULYSES v0.7.0 — Rust test status

The v0.7.0 Rust suite contains **17 test cases**: the prior core/session tests plus tests for:

1. Wrapped-key import under a different local key reference.
2. Rejection of wrong wrap context and wrong key purpose.
3. Encrypted file key-store persistence across provider reopen.
4. Rejection of an incorrect master key.
5. Binding of the key-store identity into authenticated data.
6. Provider access blocking while locked.
7. Session packet framing round-trip and invalid direction rejection.

These Rust tests have **not been executed** in the current environment because `cargo` and `rustc` are absent. Do not interpret authored tests as passing tests. Execute the commands in `docs/BUILD-STATUS.md` on a Rust-enabled machine before merging or deploying.
