# AGENTS.pt-BR.md — Guia para Agentes de IA e Contribuidores

> 🌐 **Idiomas:** [English (AGENTS.md)](AGENTS.md) | **Português**

Este arquivo define as regras de engenharia, fronteiras arquiteturais, invariantes de segurança e o fluxo de verificação para agentes de IA e contribuidores humanos no repositório **AgentMesh**.

---

## 1. Fonte Única da Verdade (Spec-Driven Development)

- **Especificação:** [`docs/SDD.md`](docs/SDD.md) (v2.0.1) é a fonte única da verdade.
- **Fluxo de trabalho:**
  1. Leia a **Fase 1 (Specify)** para entender requisitos funcionais (`FR-01`..`FR-10`), não-funcionais (`NFR-01`..`NFR-04`) e casos de borda (`EC-01`..`EC-06`).
  2. Respeite a **Fase 2 (Plan)** para arquitetura hexagonal, contratos criptográficos e schemas MCP.
  3. Execute **uma tarefa atômica por vez** da **Fase 3 (`T-01`..`T-14`)**, mantendo mudanças restritas à tarefa ativa.
  4. Valide contra a **Fase 4 (Matriz de Validação e Pipeline de CI)** antes de concluir qualquer tarefa.

---

## 2. Mapa do Workspace e Fronteiras Hexagonais

- `agentmesh-core`: tipos de domínio puros, políticas, erros e traits de porta (`TransportPort`, `SentinelPort`, `LlmClient`, `StorePort`, `CellSandboxPort`). **Sem I/O ou adaptadores.**
- `agentmesh-crypto`: identidade híbrida PQ (`Ed25519 + ML-DSA-65`, `X25519 + ML-KEM-768`), convites de uso único, `AdmissionTicket` (5 min) e `KeyStore`.
- `agentmesh-store`: persistência SQLite (`sqlx`) com criptografia AEAD em camada de aplicação + audit log *append-only* com hash encadeado.
- `agentmesh-relay`: servidor WebSocket *blind relay* com validação de tickets/revogação na borda, *rate limiting* e modo privado.
- `agentmesh-transport`: handshake híbrido `Noise_XX + ML-KEM-768`, sessão `ChaCha20-Poly1305` com *rekey*, cliente Blind Relay WS e transporte QUIC direto (`quinn`).
- `agentmesh-sentinel`: *egress reviewer* em 2 estágios (*fail-closed*): Estágio 1 determinístico (`< 5 ms`) + Estágio 2 semântico via LLM OpenAI-compatible (`timeout` 10s).
- `agentmesh-cell`: supervisor de `ConversationCell` autônoma e isolada (zero *tools*, `DropGuard`) + sandbox opcional em container (`--features container`).
- `agentmesh-mcp`: servidor MCP dual-mode (`stdio` proxy + `HTTP/SSE`) expondo as 6 ferramentas `mesh_*`.
- `agentmesh-cli`: binário principal `agentmesh` (CLI + Daemon + Control API).

---

## 3. Invariantes de Segurança Inegociáveis

1. **Sem `panic` em produção:** `unwrap()`, `expect()` e `panic!()` são proibidos fora de `#[cfg(test)]`.
2. **Zero vazamento em logs (`NFR-02`):** nunca logar chaves privadas, passphrases, tokens ou plaintext em `tracing` (`#[instrument(skip(...))]`, `zeroize::Zeroizing`, `Debug` redatado).
3. **Fail-closed obrigatório (`NFR-01`, `EC-04`):** qualquer falha, timeout ou JSON inválido no Sentinel retorna `EscalateToHuman`; binding não-loopback em VPS recusa subir sem Bearer Token configurado.
4. **Garantia em tempo de compilação (`FR-07`, `FR-08`):** nenhuma mensagem sai da `ConversationCell` sem o *newtype* `ApprovedOutboundMessage` (criado apenas após `Allow` ou aprovação humana).
5. **Cleanup garantido:** usar `std::mem::DropGuard` (Rust 1.100+) para encerramento limpo de sessões, células e containers.
6. **Build padrão 100% Pure Rust:** não introduzir dependências C/OpenSSL/`liboqs` no build padrão.
7. **Painel Web Embutido (`crates/agentmesh-cli/src/web/`):** deve permanecer embutido via `include_str!` sem dependências Node/npm/CDN e exigindo Bearer Token em tempo constante em `/api/v1/*` para binding não-loopback.
8. **Inglês no código:** código-fonte, comentários `///`, mensagens CLI/erro e commits devem ser escritos em inglês (padrão global open source).

---

## 4. Comandos de Validação Obrigatórios

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p agentmesh-cell --features container
cargo audit
```

---

## 5. Fluxo Git e Pull Requests (Obrigatório)

- **Somente via Pull Request:** Toda nova contribuição ou alteração (funcionalidades, correções, dependências ou documentação) DEVE ser feita em uma branch dedicada (`feat/...`, `fix/...`, `docs/...`, `chore/...`) e mesclada em `main` através de um **Pull Request**.
- **Proibido push direto em `main`:** Pushes diretos na branch `main` são proibidos (reforçado pelo ruleset `Protect main` no GitHub).
- **CI verde obrigatório:** Todos os checks de CI (`fmt`, `clippy -D warnings`, `test`, `static-linux-musl`, `docker-build-and-smoke`) devem passar antes do merge do PR.

