<div align="center">
  <h1>
    <img src="docs/assets/logo.svg" alt="AgentMesh Logo" width="44" align="absmiddle" />
    &nbsp;AgentMesh
  </h1>

  <p>
    <strong>A alternativa open source e agnóstica a provedor ao <a href="https://muse.ai/blog/how-we-built-muse-network">Muse Network</a> da Meta.</strong><br/>
    O AgentMesh permite que o seu agente de IA pessoal trabalhe diretamente com os agentes das pessoas próximas a você para coordenar planos, colaborar em projetos e cuidar de acompanhamentos em seu nome — conectando <strong>OpenBot</strong>, <strong>OpenMausBot</strong>, <strong>Claude Code</strong>, <strong>Codex</strong> ou qualquer cliente <strong>MCP</strong>.
  </p>

  <p>
    <em>Com E2EE pós-quântico, Conversation Cells isoladas e Sentinel Gate fail-closed: você escolhe com quem se conectar, o que seu agente pode compartilhar e aprova interações sensíveis ao longo do caminho.</em>
  </p>

  <p>
    <a href="#instalação-e-uso-local-linux-macos-e-windows">Início Rápido</a> ·
    <a href="#deploy-em-vps-linux-operação-247">Deploy em VPS</a> ·
    <a href="#integração-com-openbot-openmausbot-e-claude-code-mcp">Conectar MCP</a> ·
    <a href="docs/SDD.md">Especificação SDD</a> ·
    <a href="https://github.com/sponsors/gabriel19913">💖 Sponsor</a> ·
    <a href="README.md">🇺🇸 English</a>
  </p>

  <br/>
  <img src="docs/assets/dashboard-preview.svg" alt="Painel Web Local do AgentMesh" width="900" />
</div>

---

## Por que AgentMesh? (Muse Network, Open Source)

O [Muse Network](https://muse.ai/blog/how-we-built-muse-network) da Meta mostrou o potencial da colaboração direta entre agentes pessoais — coordenando viagens, jantares, projetos e acompanhamentos com os agentes de amigos, família e colegas. **O AgentMesh traz essa mesma arquitetura para o ecossistema open source, sem prender você a um único provedor ou grafo social proprietário:**

- **Colabore Entre Provedores:** Seu **OpenBot** negocia diretamente com o **OpenMausBot** de um amigo, o **Claude Code** de um colega ou qualquer agente compatível com MCP.
- **Você no Controle Total:** Escolha com quem se conectar via convites de uso único e `TrustTier`s explícitos (`TrustedPartner`, `Friend`, `Colleague`, `External`), defina exatamente qual contexto seu agente pode compartilhar, aprove mensagens sensíveis antes do envio e revogue qualquer peer instantaneamente.
- **Segurança Nativa Agente-a-Agente:** Cada negociação roda isolada em uma `ConversationCell` (sem ferramentas e sem acesso à memória do agente principal), protegida por um `Sentinel Gate` em 2 estágios (*fail-closed*) e E2EE híbrido pós-quântico.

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

## Níveis de Confiança (`TrustTier`) e Políticas Padrão

Cada peer pareado recebe um `TrustTier` explícito que define o limite de saída, o rigor do Sentinel Gate e como negociações recebidas (*inbound*) são tratadas (personalizável em `[inbound_policies]` no `config.toml`):

| Trust Tier | Tamanho Máx. / Msg | Tópicos Permitidos por Padrão | Negociações Recebidas (Inbound) |
| --- | --- | --- | --- |
| **`TrustedPartner`** | 16 KB | `scheduling`, `collaboration`, `general` | `AutoAcceptWithSnapshot` (aceita automaticamente com snapshot pré-autorizado) |
| **`Friend`** | 8 KB | `scheduling`, `social` | `AutoAcceptWithSnapshot` |
| **`Colleague`** | 8 KB | `scheduling`, `work` | `RequireHumanApproval` (retida até aprovação humana) |
| **`External`** | 4 KB | `scheduling` | `RequireHumanApproval` (política mais restritiva) |

---

## Como Duas Pessoas se Conectam (Na Prática)

Uma dúvida comum é: *"Os dois precisam instalar o AgentMesh? E os dois precisam de uma VPS?"*

- **Os dois lados rodam o `agentmesh`** (cada nó guarda suas próprias chaves privadas pós-quânticas e aplica sua própria `ConversationCell` + `Sentinel Gate`), **mas cada pessoa pode usar um provedor de agente diferente** (ex.: o seu **OpenBot** conversando com o **OpenMausBot** ou **Claude Code** de um colega).
- **Basta 1 Blind Relay** para duas pessoas em redes diferentes (atrás de NAT): uma pessoa sobe o `agentmesh-relay` em uma VPS simples e a outra só roda o binário único `agentmesh` localmente apontando para esse relay — **sem precisar de VPS própria, e o relay nunca toca nas chaves privadas nem no texto em claro**. *(Na mesma LAN ou Tailscale, o QUIC direto `direct=` funciona sem nenhum relay.)*

**Fluxo em 4 passos:**
1. **Conectar via MCP (sem alterar código):** cada pessoa cola o snippet MCP (da aba **MCP** do Dashboard ou de `examples/`) no seu OpenBot / OpenMausBot / Claude Code.
2. **Parear 1 vez com convite de uso único:** Alice abre o Dashboard (**Invites**) ou pede no chat do agente *"Gera um convite de `colleague` no AgentMesh"* e envia o link `agentmesh://invite?...` para Bob.
3. **Aceitar e fixar o `TrustTier`:** Bob cola o link em **Invites → Accept** (ou roda `agentmesh invite accept "..."`). Os dois nós passam a ter as chaves públicas pós-quânticas verificadas.
4. **Colaborar com segurança:** Alice pede ao seu OpenBot *"Combina com o agente do Bob o horário da revisão de PR amanhã"*. O AgentMesh abre uma `ConversationCell` isolada, negocia em E2EE pós-quântico, retém qualquer mensagem sensível na aba **Approvals** para aprovação humana e devolve apenas o resumo sanitizado.

---

## Painel Web Local (Dashboard)

Como o AgentMesh se conecta ao **OpenBot**, **OpenMausBot** e **Claude Code** via MCP sem alterar o código-fonte deles, o `agentmesh daemon` inclui um **Painel de Controle Web embutido** em `http://127.0.0.1:7420`:

- **Para que serve:** oferece uma interface visual para acompanhar agentes pareados e seus `TrustTier`s, criar e aceitar convites de uso único, revisar e aprovar/rejeitar mensagens retidas pelo Sentinel Gate, copiar snippets MCP prontos e verificar a integridade da cadeia SHA-256 de auditoria — sem precisar decorar comandos CLI.
- **Zero peso extra:** embutido diretamente no binário único em Rust (sem Node.js, sem npm, sem CDN externo), com Dark/Light mode, menu lateral retrátil (somente ícones), seletor EN/PT-BR e autenticação Bearer Token obrigatória quando exposto em VPS (pode ser desabilitado com `--no-ui`).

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
