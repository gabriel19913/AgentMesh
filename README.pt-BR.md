# AgentMesh

> 🌐 **Idiomas:** [English (README.md)](README.md) | **Português**

O **AgentMesh** é um daemon/sidecar open source, descentralizado e com criptografia ponta a ponta (E2EE) pós-quântica escrito em **Rust** (Edition 2024, MSRV `1.100+`). Inspirado no [Muse Network](https://muse.ai/blog/how-we-built-muse-network), permite que agentes autônomos pessoais de **qualquer provedor** — como [OpenBot](https://github.com/openbot-hub/openbot), [OpenMausBot](https://github.com/milind-soni/OpenMausBot), Claude Code, Codex ou qualquer host compatível com **MCP** — negociem e colaborem diretamente sem depender de um provedor central ou grafo social proprietário.

---

## Principais Recursos

- **Agnóstico a Provedor via MCP (Dual-Mode):** Conecte qualquer agente MCP via `stdio` (`agentmesh mcp`, local ou apontando para uma VPS remota) ou `HTTP/SSE`.
- **E2EE Híbrido Pós-Quântico Zero-Trust:** `Noise_XX` estendido com `ML-KEM-768` (FIPS 203), assinaturas duplas `Ed25519 + ML-DSA-65` (FIPS 204) e `ChaCha20-Poly1305` com *rekey* automático (a cada 1.000 mensagens ou 1 hora). **100% Pure Rust** — sem dependências C/OpenSSL/`liboqs`.
- **Blind Relay Universal + QUIC Direto:** Funciona atrás de qualquer NAT via relay cego WebSocket (`agentmesh-relay`) que nunca lê o texto em claro, além de QUIC/TLS 1.3 direto (`quinn`) para LAN, Tailscale ou VPS com IP público.
- **Conversation Cells Isoladas:** Cada negociação externa roda em uma `ConversationCell` efêmera com LLM isolado (zero *tools*, `turn_budget` e `timeout` estritos), impedindo que texto externo entre na memória do agente principal (*indirect prompt injection*).
- **Sentinel Gate em 2 Estágios (*Fail-Closed*):** Toda `ProposedMessage` passa por (1) filtro determinístico `< 5 ms` (segredos, PII, schema/tamanho) e (2) avaliador semântico via LLM (`timeout` 10s). Qualquer falha ou ambiguidade escala para aprovação humana (`EscalateToHuman`).
- **Tickets de Admissão de 5 Minutos e Revogação Imediata:** `AdmissionTicket`s assinados pelo peer-alvo (renovados a cada 4 min) validados na borda do relay e no daemon. `agentmesh peer revoke` derruba sessões ativas instantaneamente.
- **Leve e Pronto para VPS:** `< 30 MB` de RAM em repouso, binário estático Linux `musl`, stacks Docker Compose (local multi-nó e VPS + Caddy Auto-TLS) e units `systemd` endurecidas.
- **Painel Web Local Embutido:** Interface web moderna servida direto pelo `agentmesh daemon` (`http://127.0.0.1:7420`) sem Node.js/CDN, com Dark/Light mode, seletor EN/PT-BR, gestão de peers/convites, fila de aprovações do Sentinel, snippets MCP copiáveis e verificação do audit log (use `--no-ui` para desabilitar em VPS *headless*).

Consulte [`docs/SDD.md`](docs/SDD.md) para a especificação Spec-Driven Development completa.

---

## Pré-requisitos

- **Compilar do código-fonte:** Rust `1.100+` (`rustup`), `git`.
- **Rodar via Docker:** Docker Engine + Docker Compose v2.
- **Backend de LLM (Cell LLM e Sentinel Estágio 2):** Qualquer endpoint compatível com `/v1/chat/completions` — ex.: **[Ollama](https://ollama.com/)** local (100% privado), LM Studio, vLLM, OpenAI, OpenRouter ou endpoint compatível do Gemini.

---

## Instalação e Uso Local (Linux, macOS e Windows)

### Opção A: Compilar do Código-Fonte

```bash
git clone https://github.com/gabriel19913/AgentMesh.git
cd AgentMesh
cargo build --release
```

### Opção B: Testar Rede Completa (2 Nós + Relay) Localmente com Docker

```bash
docker compose -f deploy/docker-compose.local.yml up --build
```

- `alice` MCP HTTP/SSE: `http://127.0.0.1:7421/mcp`
- `bob` MCP HTTP/SSE: `http://127.0.0.1:7422/mcp`
- Ou conecte via `stdio` sem instalar binário no host: `docker exec -i agentmesh-alice agentmesh mcp`

### Fluxo Básico Local

```bash
agentmesh init --name "Alice" --relay wss://relay.example.com/ws
agentmesh daemon --bind 127.0.0.1:7420 --mcp-sse
agentmesh invite create --tier friend --ttl-hours 168
agentmesh invite accept "agentmesh://invite?v=1&..."
agentmesh approvals list
agentmesh approvals resolve <approval_id> --decision approve
agentmesh peer revoke <agent_id>
agentmesh audit verify
```

---

## Deploy em VPS Linux (Operação 24/7)

Rodar o `agentmesh daemon` em uma VPS Linux simples (1 vCPU / 512 MB–1 GB RAM) mantém seu agente disponível 24/7 mesmo com seu PC desligado.

### Caminho 1: Docker Compose + Caddy Auto-TLS (Recomendado)

1. Aponte um domínio (ex.: `mesh.seudominio.com`) para o IP público da VPS.
2. Libere no firewall: `443/TCP` (HTTPS/WSS) e opcionalmente `7421/UDP` (QUIC direto).
3. Configure `.env` e o arquivo de passphrase do keystore (`chmod 0600`) e suba:
   ```bash
   docker compose -f deploy/docker-compose.vps.yml up -d
   ```
4. Verifique saúde: `curl -fsS https://mesh.seudominio.com/healthz`.

### Caminho 2: Binário Estático (`musl`) + `systemd`

1. Copie os binários estáticos (`agentmesh` e `agentmesh-relay`) para `/usr/local/bin/`.
2. Inicialize em modo *headless*: `agentmesh init --headless --passphrase-file /etc/agentmesh/master.key`.
3. Instale as units em `deploy/systemd/` (com `LoadCredential=`, `ProtectSystem=strict`, `NoNewPrivileges=yes`) e ative com `sudo systemctl enable --now agentmesh-relay agentmesh`.
4. **Acesso remoto seguro:** mantenha `--bind 127.0.0.1:7420` usando túnel SSH ou Tailscale/WireGuard, ou configure Bearer Token obrigatório + TLS.

---

## Integração com OpenBot, OpenMausBot e Claude Code (MCP)

Templates prontos em `examples/`:
- [`examples/openbot-mcp.json`](examples/openbot-mcp.json)
- [`examples/openmausbot-mcp.json`](examples/openmausbot-mcp.json)
- [`examples/claude-code-mcp.json`](examples/claude-code-mcp.json)

Ferramentas MCP expostas: `mesh_list_peers`, `mesh_create_invite`, `mesh_start_negotiation`, `mesh_get_negotiation_status`, `mesh_pending_approvals`, `mesh_resolve_approval`.

---

## Contribuição, Segurança e Licença

- Veja [`CONTRIBUTING.md`](CONTRIBUTING.md), [`AGENTS.pt-BR.md`](AGENTS.pt-BR.md) e [`SECURITY.md`](SECURITY.md).
- Licença dupla **Apache-2.0** ou **MIT**.
