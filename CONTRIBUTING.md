# Contributing to AgentMesh

Thank you for your interest in contributing to **AgentMesh**!

## Spec-Driven Development (SDD)

AgentMesh follows **Spec-Driven Development**. Before opening a PR or implementing a feature, please review:

- [`docs/SDD.md`](docs/SDD.md) — Single source of truth for functional requirements (`FR-01`..`FR-10`), non-functional requirements (`NFR-01`..`NFR-04`), edge cases (`EC-01`..`EC-06`), and atomic tasks (`T-01`..`T-14`).
- [`AGENTS.md`](AGENTS.md) — Architectural boundaries, non-negotiable security invariants, and validation commands.

## Development Setup

1. Install **Rust 1.100+** (Edition 2024) via [`rustup`](https://rustup.rs/):
   ```bash
   rustup toolchain install 1.100.1
   rustup component add rustfmt clippy
   cargo install cargo-audit
   ```
2. Clone the repository and run the workspace checks:
   ```bash
   cargo check --workspace
   cargo test --workspace
   ```

## Security & Code Quality Rules

All contributions must uphold these invariants:
- **No `unwrap()`, `expect()`, or `panic!()`** in production library/binary code (only allowed inside `#[cfg(test)]`). Use `thiserror` in library crates and `anyhow` in `agentmesh-cli`.
- **Never log plaintext messages, private keys, tokens, or passphrases** (`#[instrument(skip(...))]`, `zeroize::Zeroizing`, redacted `Debug`).
- **Fail-closed everywhere:** Sentinel errors/timeouts, invalid tickets, or unauthenticated non-loopback bindings must deny/escalate by default.
- **Pure Rust default build:** Do not introduce external C/OpenSSL/`liboqs` dependencies into the default feature set.
- **English first:** Code, doc comments (`///`), CLI output, error messages, and commit messages should be in English.

## Pull Request Checklist

Before submitting a PR, ensure the full CI gate passes with zero warnings:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo audit
```

## License

By contributing, you agree that your contributions will be dual-licensed under **Apache-2.0 OR MIT**.
