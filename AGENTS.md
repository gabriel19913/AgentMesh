# AGENTS.md — AI Agent & Contributor Guide

> 🌐 **Languages:** **English** | [Português (AGENTS.pt-BR.md)](AGENTS.pt-BR.md)

This file defines the engineering rules, architectural boundaries, security invariants, and verification workflow for AI coding agents and human contributors working on **AgentMesh**.

---

## 1. Single Source of Truth (Spec-Driven Development)

- **Specification:** [`docs/SDD.md`](docs/SDD.md) (v2.0.1) is the single source of truth.
- **Workflow:**
  1. Read **Phase 1 (Specify)** for functional requirements (`FR-01`..`FR-10`), non-functional requirements (`NFR-01`..`NFR-04`), and edge cases (`EC-01`..`EC-06`).
  2. Follow **Phase 2 (Plan)** for hexagonal boundaries, cryptographic contracts, and MCP schemas.
  3. Execute **one atomic task at a time** from **Phase 3 (Tasks: `T-01`..`T-14`)**. Keep changes scoped to the active task.
  4. Validate against **Phase 4 (Validation Matrix & CI Pipeline)** before marking any task complete.

---

## 2. Workspace Map & Hexagonal Boundaries

```text
agentmesh/
├── Cargo.toml                  # Workspace root (Edition 2024, MSRV 1.100+, workspace.lints)
├── rust-toolchain.toml         # Pins Rust 1.100.1 + rustfmt + clippy
├── .cargo/config.toml          # Supply chain hardening (global-min-publish-age = "3 days")
├── docs/SDD.md                 # Original SDD v2.0.1 specification (do not alter contracts)
├── crates/
│   ├── agentmesh-core/         # Pure domain types, policies, errors, hexagonal Port traits (NO I/O)
│   ├── agentmesh-crypto/       # Hybrid PQ identity (Ed25519+ML-DSA-65, X25519+ML-KEM-768), invites, tickets, keystore
│   ├── agentmesh-store/        # Encrypted SQLite persistence (sqlx) + hash-chained append-only audit log
│   ├── agentmesh-relay/        # Blind WebSocket relay binary + edge ticket/revocation enforcement + rate limiting
│   ├── agentmesh-transport/    # Noise_XX + ML-KEM-768 hybrid handshake, ChaCha20-Poly1305, WS Relay + Direct QUIC
│   ├── agentmesh-sentinel/     # 2-stage fail-closed egress gate (Stage 1 regex <5ms + Stage 2 OpenAI-compat LLM)
│   ├── agentmesh-cell/         # Isolated autonomous ConversationCell supervisor (+ optional --features container)
│   ├── agentmesh-mcp/          # Dual-mode MCP server (stdio proxy + HTTP/SSE) exposing the 6 mesh_* tools
│   └── agentmesh-cli/          # Main `agentmesh` binary (CLI + Daemon + Control API)
├── deploy/                     # Dockerfile, docker-compose.vps.yml, docker-compose.local.yml, systemd units
├── examples/                   # Ready-to-use MCP configs (OpenBot, OpenMausBot, Claude Code) & config.example.toml
└── tests/                      # End-to-end multi-node integration tests (`transport_e2e`)
```

### Dependency Rules
- `agentmesh-core` MUST remain free of network, filesystem, database, or LLM HTTP clients. All adapters depend on `agentmesh-core` traits (`TransportPort`, `SentinelPort`, `LlmClient`, `StorePort`, `CellSandboxPort`).
- Library crates use `thiserror`; only binaries (`agentmesh-cli`, `agentmesh-relay`) use `anyhow`.
- Default workspace build MUST stay **100% Pure Rust** (no external C/OpenSSL/`liboqs` requirements). Optional container isolation (`bollard`) MUST remain gated behind `--features container` in `agentmesh-cell`.
- **Embedded Web UI (`crates/agentmesh-cli/src/web/` & `control_api.rs`):** MUST remain embedded via `include_str!` with zero Node.js/npm build dependencies and zero external CDN assets, and MUST enforce constant-time Bearer Token auth on `/api/v1/*` whenever bound to non-loopback addresses.

---

## 3. Non-Negotiable Security Invariants

1. **No Panics in Production:** `unwrap()`, `expect()`, and `panic!()` are forbidden outside `#[cfg(test)]`. Enforced via `[workspace.lints.clippy]`.
2. **Zero Secret/Plaintext Logging (`NFR-02`):** Never log private keys, passphrases, auth tokens, or message plaintext in `tracing` events. Always use `#[instrument(skip(...))]`, `zeroize::Zeroizing`, and redacted `Debug` implementations.
3. **Fail-Closed Everywhere (`NFR-01`, `EC-04`):**
   - Any Sentinel error, HTTP failure, timeout (`10s` default), or malformed JSON MUST return `SentinelVerdict::EscalateToHuman { risk_level: RiskLevel::High, .. }` — never `Allow`.
   - Any invalid/expired/revoked `AdmissionTicket` MUST terminate/reject the connection.
   - Non-loopback binding of the Control API or MCP HTTP/SSE on a VPS MUST refuse to start without a configured Bearer Token (compared in constant time).
4. **Compile-Time Egress Enforcement (`FR-07`, `FR-08`):** `ConversationCell` outbound transport MUST only accept an opaque `ApprovedOutboundMessage` constructible solely after `SentinelVerdict::Allow` or explicit human `ApprovalDecision::Approve`.
5. **Guaranteed Cleanup:** Use `std::mem::DropGuard` (Rust 1.100+) for session, cell, and container cleanup on error/cancellation paths.
6. **Headless VPS Keystore Safety:** Never accept keystore passphrases via CLI flags (leaks in `ps aux`). Support OS Keychain (`keyring`) with encrypted file fallback (`Argon2id + XChaCha20-Poly1305`) unlocked via `0600` passphrase file (`--passphrase-file`, `AGENTMESH_KEYSTORE_PASSPHRASE_FILE`, or systemd `LoadCredential=`).

---

## 4. Development & Verification Commands

Run the full CI gate before finishing any task or PR:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p agentmesh-cell --features container
cargo audit
```

Targeted verification per SDD Section 4.2:

```bash
cargo test -p agentmesh-crypto                                  # FR-01, FR-02, FR-05, EC-02
cargo test -p agentmesh-store                                   # FR-03, FR-06
cargo test --test transport_e2e                                 # FR-04, EC-01, EC-06
cargo test -p agentmesh-sentinel -p agentmesh-cell              # FR-07, FR-08, EC-03..05, NFR-01, NFR-03
cargo test -p agentmesh-mcp -p agentmesh-cli                    # FR-09, FR-10
cargo test --workspace --features proptest                      # Property-based wire/parser tests
```

---

## 5. Git & Pull Request Workflow (Mandatory)

- **Pull Requests Only:** Every change — features, bug fixes, dependency updates, or documentation — MUST be developed on a dedicated branch (`feat/...`, `fix/...`, `docs/...`, `chore/...`) and submitted via a **Pull Request** targeting `main`.
- **No Direct Pushes to `main`:** Direct pushes to `main` are forbidden (enforced by the `Protect main` branch ruleset on GitHub).
- **Green CI Required:** All CI checks (`fmt`, `clippy -D warnings`, `test`, `static-linux-musl`, `docker-build-and-smoke`) must pass before merging a PR.

