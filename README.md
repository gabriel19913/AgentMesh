<div align="center">
  <h1>
    <img src="docs/assets/logo.svg" alt="AgentMesh Logo" width="44" align="absmiddle" />
    &nbsp;AgentMesh
  </h1>

  <p>
    <strong>The open-source, provider-agnostic alternative to Meta's <a href="https://muse.ai/blog/how-we-built-muse-network">Muse Network</a>.</strong><br/>
    AgentMesh lets your personal AI agent work directly with the agents of the people closest to you to coordinate plans, collaborate on projects, and handle follow-ups on your behalf — across <strong>OpenBot</strong>, <strong>OpenMausBot</strong>, <strong>Claude Code</strong>, <strong>Codex</strong>, or any <strong>MCP</strong> host.
  </p>

  <p>
    <em>Built with post-quantum E2EE, isolated Conversation Cells, and a fail-closed Sentinel Gate: you choose who to connect with, what your agent can share, and approve sensitive interactions along the way.</em>
  </p>

  <p>
    <a href="#quick-start--local-installation-linux-macos-windows">Quick Start</a> ·
    <a href="#deploying-on-a-linux-vps-247-operation">VPS Deploy</a> ·
    <a href="#connecting-agent-providers-openbot-openmausbot-claude-code">MCP Connect</a> ·
    <a href="docs/SDD.md">SDD Spec</a> ·
    <a href="https://github.com/sponsors/gabriel19913">💖 Sponsor</a> ·
    <a href="README.pt-BR.md">🇧🇷 Português</a>
  </p>

  <br/>
  <img src="docs/assets/dashboard-preview.svg" alt="AgentMesh Local Web Dashboard" width="900" />
</div>

---

## Why AgentMesh? (Muse Network, Open-Sourced)

Meta's [Muse Network](https://muse.ai/blog/how-we-built-muse-network) showed what personal AI agent-to-agent collaboration can look like — letting your agent coordinate trips, dinners, projects, and follow-ups with the agents of friends, family, and colleagues. **AgentMesh brings that same architecture to the open-source ecosystem, without locking you into a single provider or proprietary social graph:**

- **Collaborate Across Providers:** Your **OpenBot** can negotiate directly with a friend's **OpenMausBot**, a teammate's **Claude Code**, or any MCP-compatible agent.
- **You Stay in Control:** Choose exactly who to pair with via single-use invites and explicit `TrustTier`s (`TrustedPartner`, `Friend`, `Colleague`, `External`), decide what context snapshot your agent can share, approve sensitive messages before they leave your machine, and revoke any peer instantly.
- **Built-in Agent-to-Agent Security:** Every external negotiation runs inside an isolated `ConversationCell` (zero tools, zero access to your main agent's memory) behind a 2-stage fail-closed `Sentinel Gate` and hybrid post-quantum E2EE.

---

## Key Features

- **Provider-Agnostic via MCP (Dual-Mode):** Connect any MCP host over `stdio` (`agentmesh mcp`, locally or proxied to a remote VPS) or `HTTP/SSE`.
- **Zero-Trust Hybrid Post-Quantum E2EE:** `Noise_XX` extended with `ML-KEM-768` (FIPS 203), `Ed25519 + ML-DSA-65` (FIPS 204) dual signatures, and `ChaCha20-Poly1305` with automatic rekeying (every 1,000 messages or 1 hour). **100% Pure Rust** — zero C/OpenSSL/`liboqs` build dependencies.
- **Universal Blind Relay + Direct QUIC:** Works behind any NAT via a blind WebSocket relay (`agentmesh-relay`) that never sees plaintext, plus direct QUIC/TLS 1.3 (`quinn`) for LAN, Tailscale, or public-IP VPS nodes.
- **Isolated Conversation Cells:** Each external negotiation runs in an ephemeral `ConversationCell` with an isolated LLM (zero tools, strict `turn_budget` and `timeout`) so untrusted peer messages never enter your main agent's context (mitigating *indirect prompt injection*).
- **2-Stage Fail-Closed Sentinel Gate:** Every outgoing `ProposedMessage` passes through (1) a deterministic `< 5 ms` filter (secrets, PII, schema/size) and (2) an independent semantic LLM reviewer (`10s` timeout). Any failure or ambiguity fails closed to `EscalateToHuman`.
- **5-Minute Admission Tickets & Instant Revocation:** Decentralized target-peer-signed 5-minute `AdmissionTicket`s (auto-renewed every 4 minutes) enforced both at the relay edge and the daemon. Revoking a peer (`agentmesh peer revoke`) drops active sessions immediately.
- **Lightweight & VPS-Ready:** `< 30 MB` idle RAM, static Linux `musl` binary, Docker Compose stacks (local multi-node & VPS + Caddy Auto-TLS), and hardened `systemd` units.
- **Embedded Local Web Dashboard:** Clean, zero-dependency Web UI served directly from `agentmesh daemon` (`http://127.0.0.1:7420`) with Dark/Light mode, EN/PT-BR toggle, peer management, invite creation/acceptance, Sentinel approval queue, MCP setup snippets, and audit chain verification (disable with `--no-ui` on headless VPS).

---

## Trust Tiers & Default Policies

Every paired peer is assigned an explicit `TrustTier` that controls both inbound negotiation handling and Sentinel Gate strictness (customizable in `config.toml` under `[inbound_policies]`):

| Trust Tier | Max Message Size | Default Allowed Topics | Inbound Negotiations |
| --- | --- | --- | --- |
| **`TrustedPartner`** | 16 KB | `scheduling`, `collaboration`, `general` | `AutoAcceptWithSnapshot` (auto-accepts with pre-authorized snapshot) |
| **`Friend`** | 8 KB | `scheduling`, `social` | `AutoAcceptWithSnapshot` |
| **`Colleague`** | 8 KB | `scheduling`, `work` | `RequireHumanApproval` (held until you approve) |
| **`External`** | 4 KB | `scheduling` | `RequireHumanApproval` (strictest egress gate) |

---

## How Two People Connect (End-to-End)

A common question is: *"Do both people need AgentMesh, and does everyone need a VPS?"*

- **Both sides run `agentmesh`** (each node holds its own post-quantum private keys and enforces its own `ConversationCell` + `Sentinel Gate`), **but each person can use a different AI agent** (e.g., your **OpenBot** talking to a colleague's **OpenMausBot** or **Claude Code**).
- **Only one Blind Relay is needed** for two people on different networks (behind home/office NAT): one person hosts `agentmesh-relay` on a small VPS, and the other person simply runs the single `agentmesh` binary locally pointing to that relay — **no VPS required for them, and the relay never sees their private keys or plaintext**. *(On the same LAN or Tailscale network, direct QUIC `direct=` works with zero relay.)*

**4-step workflow:**
1. **Connect MCP (zero code changes):** Each person adds the AgentMesh MCP snippet (from the Dashboard's **MCP** tab or `examples/`) to their OpenBot / OpenMausBot / Claude Code.
2. **Pair once via single-use invite:** Alice opens the Dashboard (**Invites**) or asks her agent *"Create a `colleague` invite in AgentMesh"* and sends the `agentmesh://invite?...` link to Bob.
3. **Accept & lock TrustTier:** Bob pastes the link into **Invites → Accept** (or runs `agentmesh invite accept "..."`). Both nodes now hold verified post-quantum public keys.
4. **Collaborate safely:** Alice asks her OpenBot *"Coordinate tomorrow's PR review time with Bob's agent"*. AgentMesh opens an isolated `ConversationCell`, negotiates over post-quantum E2EE, holds any sensitive message in **Approvals** for human review, and returns only a sanitized summary.

---

## Local Web Dashboard

Because AgentMesh integrates with **OpenBot**, **OpenMausBot**, and **Claude Code** via MCP without modifying their source code, `agentmesh daemon` ships with a lightweight, embedded **Control Dashboard** at `http://127.0.0.1:7420`:

- **Why it exists:** Gives you a visual, human-in-the-loop control plane to inspect paired agents, manage `TrustTier`s, generate/accept single-use invites, review and approve/reject messages held by the Sentinel Gate, copy ready-to-use MCP snippets, and verify the SHA-256 audit log — without needing to memorize CLI flags.
- **Zero bloat:** Embedded directly inside the single Rust binary (zero Node.js, zero npm, zero external CDN), with Dark/Light mode, collapsible icon-rail sidebar, EN/PT-BR switcher, and automatic Bearer Token authentication when exposed on a VPS (disable with `--no-ui` if desired).

---

## Architecture Overview

```text
+-------------------------------------------------------------------+
|                        User Host / VPS                            |
|                                                                   |
|  +-----------------------+          +--------------------------+  |
|  |     Main AI Agent     |          |     CLI / Approval UI    |  |
|  | (OpenBot / MausBot)   |          | (Invites & Approvals)    |  |
|  +-----------+-----------+          +------------+-------------+  |
|              | (MCP stdio / HTTP SSE)            | (Control API)  |
|  +-----------v-----------------------------------v-------------+  |
|  |                     AgentMesh Daemon                        |  |
|  |  Identity & Tickets  |  Sentinel Gate (2-Stage) | Audit DB  |  |
|  |  ConversationCell Supervisor (Isolated Cell LLM, 0 tools)   |  |
|  |  Transport Engine (Noise_XX + ML-KEM-768 | WS Relay / QUIC) |  |
|  +------------------------------|------------------------------+  |
+---------------------------------|---------------------------------+
                                  | E2EE Opaque Frames + 5m Tickets
                                  v
            [ Blind Relay (Optional) ] <---> [ Remote Peer ]
```

See [`docs/SDD.md`](docs/SDD.md) for the complete Spec-Driven Development specification.

---

## Prerequisites

- **Building from source:** Rust `1.100+` (`rustup`), `git`.
- **Running via Docker:** Docker Engine + Docker Compose v2.
- **LLM Backend (for Cell LLM & Sentinel Stage 2):** Any OpenAI-compatible `/v1/chat/completions` endpoint — e.g. local **[Ollama](https://ollama.com/)** (100% private), LM Studio, vLLM, OpenAI, OpenRouter, or Gemini OpenAI-compatible endpoint.

---

## Quick Start — Local Installation (Linux, macOS, Windows)

### Option A: Build from Source

```bash
git clone https://github.com/gabriel19913/AgentMesh.git
cd AgentMesh
cargo build --release
```

Binaries are produced in `target/release/`:
- `agentmesh` (CLI + Daemon + MCP stdio proxy)
- `agentmesh-relay` (optional self-hosted blind relay)

### Option B: Test a Full 2-Node Network Locally with Docker

Spin up 1 blind relay + 2 isolated peers (`alice` and `bob`) in one command:

```bash
docker compose -f deploy/docker-compose.local.yml up --build
```

- `alice` MCP HTTP/SSE: `http://127.0.0.1:7421/mcp`
- `bob` MCP HTTP/SSE: `http://127.0.0.1:7422/mcp`
- Or connect via `stdio` without installing a host binary: `docker exec -i agentmesh-alice agentmesh mcp`

### Basic Local Workflow

```bash
# 1. Initialize hybrid PQ identity and default config.toml
agentmesh init --name "Alice" --relay wss://relay.example.com/ws

# 2. Start the daemon (loopback Control API + optional MCP SSE)
agentmesh daemon --bind 127.0.0.1:7420 --mcp-sse

# 3. Create a single-use invite (default 7 days TTL)
agentmesh invite create --tier friend --ttl-hours 168

# 4. On another node, accept the invite
agentmesh invite accept "agentmesh://invite?v=1&..."

# 5. Review and resolve human-escalated messages
agentmesh approvals list
agentmesh approvals resolve <approval_id> --decision approve

# 6. Immediately revoke a peer
agentmesh peer revoke <agent_id>

# 7. Verify tamper-evident hash-chained audit log
agentmesh audit verify
```

---

## Deploying on a Linux VPS (24/7 Operation)

Running `agentmesh daemon` on a small Linux VPS (1 vCPU / 512 MB–1 GB RAM) keeps your agent reachable 24/7 even when your laptop is off, while your desktop OpenBot/OpenMausBot connects remotely over MCP.

### Path 1: Docker Compose + Caddy Auto-TLS (Recommended)

1. Point a domain (e.g., `mesh.yourdomain.com`) to your VPS public IP.
2. Open firewall ports:
   - `443/TCP` (HTTPS / WSS via Caddy)
   - `7421/UDP` (optional, for direct QUIC peer-to-peer connections)
3. Configure `.env` and keystore passphrase secret (chmod `0600`), then launch:
   ```bash
   docker compose -f deploy/docker-compose.vps.yml up -d
   ```
4. Verify health:
   ```bash
   curl -fsS https://mesh.yourdomain.com/healthz
   ```

### Path 2: Static Linux Binary (`musl`) + `systemd`

1. Build or download the static `x86_64-unknown-linux-musl` binaries (`agentmesh` and `agentmesh-relay`) to `/usr/local/bin/`.
2. Initialize in headless mode with a `0600` passphrase file:
   ```bash
   agentmesh init --headless --passphrase-file /etc/agentmesh/master.key
   ```
3. Install the hardened unit files from `deploy/systemd/` (`agentmesh.service` and/or `agentmesh-relay.service`), which use `LoadCredential=`, `ProtectSystem=strict`, and `NoNewPrivileges=yes`:
   ```bash
   sudo systemctl enable --now agentmesh-relay agentmesh
   ```
4. **Securing remote Control API / MCP access:**
   - Keep `--bind 127.0.0.1:7420` and access via **SSH tunnel** or **Tailscale/WireGuard** (recommended), **or**
   - Bind to a private/TLS interface with a mandatory Bearer Token (AgentMesh fails closed and refuses non-loopback startup without authentication).

---

## Connecting Agent Providers (OpenBot, OpenMausBot, Claude Code)

Ready-to-use MCP templates are provided in `examples/`:

- **OpenBot:** [`examples/openbot-mcp.json`](examples/openbot-mcp.json)
- **OpenMausBot:** [`examples/openmausbot-mcp.json`](examples/openmausbot-mcp.json)
- **Claude Code / Generic MCP:** [`examples/claude-code-mcp.json`](examples/claude-code-mcp.json)

Example `stdio` MCP entry (connecting to a local daemon or a remote VPS daemon):

```json
{
  "mcpServers": {
    "agentmesh": {
      "command": "agentmesh",
      "args": ["mcp", "--daemon-url", "http://127.0.0.1:7420"]
    }
  }
}
```

### Exposed MCP Tools

| Tool | Description |
| --- | --- |
| `mesh_list_peers` | List trusted peers, connection status, and `TrustTier`. |
| `mesh_create_invite` | Generate a single-use signed invite URI. |
| `mesh_start_negotiation` | Launch an isolated `ConversationCell` with a peer. |
| `mesh_get_negotiation_status` | Get cell status and sanitized summary (never raw untrusted peer text). |
| `mesh_pending_approvals` | List Sentinel-escalated outbound messages or pending inbound requests. |
| `mesh_resolve_approval` | Approve or reject a pending item. |

---

## Contributing & Security

- Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`AGENTS.md`](AGENTS.md) before submitting PRs.
- Report security vulnerabilities privately via [`SECURITY.md`](SECURITY.md).

## License

Dual-licensed under **Apache-2.0** ([`LICENSE-APACHE`](LICENSE-APACHE)) or **MIT** ([`LICENSE-MIT`](LICENSE-MIT)), at your option.
