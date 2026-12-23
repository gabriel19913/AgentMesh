const I18N = {
  en: {
    subtitle: "Post-Quantum E2EE",
    nav_overview: "Overview",
    nav_peers: "Peers",
    nav_invites: "Invites",
    nav_approvals: "Sentinel Approvals",
    nav_mcp: "MCP Connect",
    nav_audit: "Security & Audit",
    daemon_online: "Daemon Online",
    node_id: "Node AgentId",
    refresh: "Refresh",
    kpi_active_peers: "Active Peers",
    kpi_pending: "Pending Approvals",
    kpi_audit: "Verified Audit Entries",
    kpi_revoked: "Revoked Peers",
    node_summary: "Node Configuration & Cryptographic Posture",
    display_name: "Display Name",
    relay_url: "Blind Relay",
    pq_suite: "Hybrid PQ Suite",
    sentinel_mode: "Sentinel Egress Gate",
    peers_title: "Paired Agents",
    peers_sub: "Paired agents and trust tiers",
    invites_sub: "Single-use signed pairing links",
    approvals_sub: "Outbound messages held by the Sentinel gate",
    col_name: "Name",
    col_agent_id: "AgentId",
    col_tier: "Trust Tier",
    col_status: "Status",
    col_actions: "Actions",
    create_invite: "Create Single-Use Invite",
    ttl_hours: "TTL (hours)",
    direct_addr: "Direct QUIC Address (optional, VPS)",
    btn_generate_invite: "Generate Signed Invite",
    copy_uri: "Copy URI",
    accept_invite: "Accept Peer Invite",
    invite_uri: "Invite URI",
    peer_nickname: "Nickname (optional)",
    btn_accept_invite: "Verify & Pair Peer",
    approvals_title: "Sentinel Escalated Messages",
    mcp_title: "Connect OpenBot, OpenMausBot & Claude Code (MCP)",
    mcp_desc: "Copy the configuration below into your MCP host — zero source code changes required.",
    copy: "Copy",
    audit_title: "Tamper-Evident Audit Hash Chain",
    audit_desc: "Every pairing, revocation, and Sentinel decision is chained with SHA-256 in encrypted local SQLite.",
    btn_verify_audit: "Verify Audit Chain",
    no_peers: "No paired agents yet. Create or accept an invite to connect.",
    no_approvals: "No messages waiting for human approval.",
  },
  pt: {
    subtitle: "E2EE Pós-Quântico",
    nav_overview: "Visão Geral",
    nav_peers: "Agentes (Peers)",
    nav_invites: "Convites",
    nav_approvals: "Aprovações Sentinel",
    nav_mcp: "Conectar MCP",
    nav_audit: "Segurança & Auditoria",
    daemon_online: "Daemon Online",
    node_id: "AgentId do Nó",
    refresh: "Atualizar",
    kpi_active_peers: "Peers Ativos",
    kpi_pending: "Aprovações Pendentes",
    kpi_audit: "Entradas de Auditoria",
    kpi_revoked: "Peers Revogados",
    node_summary: "Configuração do Nó e Postura Criptográfica",
    display_name: "Nome de Exibição",
    relay_url: "Blind Relay",
    pq_suite: "Suíte Híbrida PQ",
    sentinel_mode: "Sentinel Egress Gate",
    peers_title: "Agentes Pareados",
    peers_sub: "Agentes pareados e níveis de confiança",
    invites_sub: "Links assinados de pareamento de uso único",
    approvals_sub: "Mensagens retidas pelo Sentinel Gate aguardando decisão",
    col_name: "Nome",
    col_agent_id: "AgentId",
    col_tier: "Trust Tier",
    col_status: "Status",
    col_actions: "Ações",
    create_invite: "Criar Convite de Uso Único",
    ttl_hours: "Validade (horas)",
    direct_addr: "Endereço QUIC Direto (opcional, VPS)",
    btn_generate_invite: "Gerar Convite Assinado",
    copy_uri: "Copiar URI",
    accept_invite: "Aceitar Convite de Peer",
    invite_uri: "URI do Convite",
    peer_nickname: "Apelido (opcional)",
    btn_accept_invite: "Verificar e Parear Peer",
    approvals_title: "Mensagens Escaladas pelo Sentinel",
    mcp_title: "Conectar OpenBot, OpenMausBot e Claude Code (MCP)",
    mcp_desc: "Copie a configuração abaixo no seu cliente MCP — sem alterar nenhuma linha de código.",
    copy: "Copiar",
    audit_title: "Cadeia de Auditoria SHA-256",
    audit_desc: "Cada pareamento, revogação e decisão do Sentinel é encadeada com SHA-256 no SQLite criptografado.",
    btn_verify_audit: "Verificar Cadeia de Auditoria",
    no_peers: "Nenhum agente pareado ainda. Crie ou aceite um convite para conectar.",
    no_approvals: "Nenhuma mensagem aguardando aprovação humana.",
  },
};

let state = {
  lang: localStorage.getItem("am_lang") || "en",
  theme: localStorage.getItem("am_theme") || (window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"),
  sidebarCollapsed: localStorage.getItem("am_sidebar") === "collapsed",
  token: localStorage.getItem("am_token") || "",
  peers: [],
  approvals: [],
};

function t(key) {
  return (I18N[state.lang] && I18N[state.lang][key]) || I18N.en[key] || key;
}

function applyTheme() {
  document.documentElement.setAttribute("data-theme", state.theme);
  const sun = document.getElementById("icon-sun");
  const moon = document.getElementById("icon-moon");
  if (sun && moon) {
    sun.classList.toggle("hidden", state.theme !== "dark");
    moon.classList.toggle("hidden", state.theme === "dark");
  }
}

function applySidebar() {
  const sb = document.getElementById("sidebar");
  if (sb) sb.classList.toggle("collapsed", state.sidebarCollapsed);
}

function applyLang() {
  document.getElementById("btn-lang").textContent = state.lang === "en" ? "EN" : "PT-BR";
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    el.textContent = t(key);
  });
  renderPeers();
  renderApprovals();
}

function showToast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => el.classList.add("hidden"), 3200);
}

async function api(path, opts = {}) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (state.token) headers["Authorization"] = `Bearer ${state.token}`;
  const res = await fetch(path, { ...opts, headers });
  if (res.status === 401) {
    document.getElementById("auth-modal").classList.remove("hidden");
    throw new Error("Unauthorized");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

async function refreshAll() {
  try {
    const [status, peersRes, appRes] = await Promise.all([
      api("/api/v1/status"),
      api("/api/v1/peers"),
      api("/api/v1/approvals"),
    ]);

    document.getElementById("top-agent-id").textContent = status.agent_id;
    document.getElementById("kpi-active").textContent = status.peers_active;
    document.getElementById("kpi-revoked").textContent = status.peers_revoked;
    document.getElementById("kpi-approvals").textContent = status.pending_approvals;
    document.getElementById("kpi-audit").textContent = status.audit_entries;
    document.getElementById("nav-peers-count").textContent = status.peers_active;
    document.getElementById("nav-approvals-count").textContent = status.pending_approvals;

    document.getElementById("ov-name").textContent = status.display_name;
    document.getElementById("ov-relay").textContent = status.relay_url;
    document.getElementById("ov-pq").textContent = status.pq_suite;

    state.peers = peersRes.peers || [];
    state.approvals = appRes.approvals || [];
    renderPeers();
    renderApprovals();
    renderMcpSnippets();
  } catch (err) {
    if (err.message !== "Unauthorized") console.error(err);
  }
}

function renderPeers() {
  const tbody = document.getElementById("peers-tbody");
  const q = (document.getElementById("peer-search").value || "").toLowerCase();
  const filtered = state.peers.filter((p) => {
    const hay = `${p.display_name || ""} ${p.agent_id} ${p.trust_tier}`.toLowerCase();
    return hay.includes(q);
  });

  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="subhead">${t("no_peers")}</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered
    .map((p) => {
      const label = p.display_name || "Peer";
      const initials = label
        .split(/\s+/)
        .filter(Boolean)
        .slice(0, 2)
        .map((w) => w[0].toUpperCase())
        .join("") || "AM";
      return `<tr>
        <td>
          <div class="peer-cell">
            <span class="peer-avatar ${p.status}">${escapeHtml(initials)}</span>
            <span>${escapeHtml(p.display_name || "—")}</span>
          </div>
        </td>
        <td><code>${escapeHtml(p.agent_id.slice(0, 22))}...</code></td>
        <td><span class="tag">${escapeHtml(p.trust_tier)}</span></td>
        <td><span class="tag ${p.status}">${escapeHtml(p.status)}</span></td>
        <td class="right">${
          p.status === "active"
            ? `<button class="btn-danger" onclick="revokePeer('${escapeHtml(p.agent_id)}')">Revoke</button>`
            : "—"
        }</td>
      </tr>`;
    })
    .join("");
}

function renderApprovals() {
  const wrap = document.getElementById("approvals-list");
  if (!state.approvals.length) {
    wrap.innerHTML = `<div class="panel subhead">${t("no_approvals")}</div>`;
    return;
  }
  wrap.innerHTML = state.approvals
    .map(
      (a) => `<div class="panel">
        <div class="panel-head-row">
          <strong>${escapeHtml(a.risk_level)} · ${escapeHtml(a.reason)}</strong>
          <code>${escapeHtml(a.peer_id.slice(0, 18))}...</code>
        </div>
        <pre class="code-box">${escapeHtml(a.proposed_text)}</pre>
        <div style="display:flex;gap:8px;margin-top:12px;">
          <button class="btn-primary" onclick="resolveApproval('${escapeHtml(a.approval_id)}','approve')">Approve</button>
          <button class="btn-danger" onclick="resolveApproval('${escapeHtml(a.approval_id)}','reject')">Reject</button>
        </div>
      </div>`
    )
    .join("");
}

function renderMcpSnippets() {
  const origin = window.location.origin;
  document.getElementById("mcp-snippet-stdio").textContent = JSON.stringify(
    {
      mcpServers: {
        agentmesh: {
          command: "agentmesh",
          args: ["mcp", "--daemon-url", origin],
        },
      },
    },
    null,
    2
  );
  document.getElementById("mcp-snippet-docker").textContent = JSON.stringify(
    {
      mcpServers: {
        agentmesh: {
          command: "docker",
          args: ["exec", "-i", "agentmesh-alice", "agentmesh", "mcp"],
        },
      },
    },
    null,
    2
  );
}

window.revokePeer = async function (agentId) {
  if (!confirm(`Revoke peer ${agentId}?`)) return;
  try {
    await api(`/api/v1/peers/${encodeURIComponent(agentId)}/revoke`, {
      method: "POST",
      body: JSON.stringify({ reason: "Revoked from dashboard" }),
    });
    showToast("Peer revoked.");
    refreshAll();
  } catch (e) {
    showToast(e.message);
  }
};

window.resolveApproval = async function (approvalId, decision) {
  try {
    await api(`/api/v1/approvals/${encodeURIComponent(approvalId)}/resolve`, {
      method: "POST",
      body: JSON.stringify({ decision }),
    });
    showToast(`Approval ${decision}d.`);
    refreshAll();
  } catch (e) {
    showToast(e.message);
  }
};

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// Event Listeners
document.getElementById("nav").addEventListener("click", (e) => {
  const btn = e.target.closest(".nav-item");
  if (!btn) return;
  document.querySelectorAll(".nav-item").forEach((b) => b.classList.remove("active"));
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
  btn.classList.add("active");
  document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
});

document.getElementById("btn-theme").addEventListener("click", () => {
  state.theme = state.theme === "dark" ? "light" : "dark";
  localStorage.setItem("am_theme", state.theme);
  applyTheme();
});

document.getElementById("btn-sidebar").addEventListener("click", () => {
  state.sidebarCollapsed = !state.sidebarCollapsed;
  localStorage.setItem("am_sidebar", state.sidebarCollapsed ? "collapsed" : "expanded");
  applySidebar();
});

document.getElementById("btn-lang").addEventListener("click", () => {
  state.lang = state.lang === "en" ? "pt" : "en";
  localStorage.setItem("am_lang", state.lang);
  applyLang();
});

document.getElementById("btn-refresh").addEventListener("click", () => {
  refreshAll();
  showToast("Refreshed.");
});

document.getElementById("copy-agent-id").addEventListener("click", () => {
  navigator.clipboard.writeText(document.getElementById("top-agent-id").textContent);
  showToast("AgentId copied!");
});

document.getElementById("peer-search").addEventListener("input", renderPeers);

document.getElementById("tier-selector").addEventListener("click", (e) => {
  const btn = e.target.closest(".tier-opt");
  if (!btn) return;
  document.querySelectorAll(".tier-opt").forEach((b) => {
    b.classList.remove("active");
    b.setAttribute("aria-checked", "false");
  });
  btn.classList.add("active");
  btn.setAttribute("aria-checked", "true");
  document.getElementById("inv-tier").value = btn.dataset.tier;
});

document.getElementById("form-create-invite").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const res = await api("/api/v1/invites/create", {
      method: "POST",
      body: JSON.stringify({
        tier: document.getElementById("inv-tier").value,
        ttl_hours: Number(document.getElementById("inv-ttl").value) || 168,
        direct: document.getElementById("inv-direct").value || null,
      }),
    });
    document.getElementById("invite-output").value = res.invite_uri;
    document.getElementById("invite-output-wrap").classList.remove("hidden");
    showToast("Signed invite generated!");
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById("btn-copy-invite").addEventListener("click", () => {
  navigator.clipboard.writeText(document.getElementById("invite-output").value);
  showToast("Invite URI copied!");
});

document.getElementById("form-accept-invite").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const res = await api("/api/v1/invites/accept", {
      method: "POST",
      body: JSON.stringify({
        uri: document.getElementById("acc-uri").value,
        name: document.getElementById("acc-name").value || null,
      }),
    });
    document.getElementById("acc-uri").value = "";
    document.getElementById("acc-name").value = "";
    showToast(`Paired with ${res.peer_id.slice(0, 16)}... (${res.trust_tier})`);
    refreshAll();
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById("btn-verify-audit").addEventListener("click", async () => {
  try {
    const res = await api("/api/v1/audit/verify");
    document.getElementById("audit-result").textContent = `Valid SHA-256 chain (${res.entries} entries).`;
    document.getElementById("audit-result").className = "ok-text";
  } catch (err) {
    document.getElementById("audit-result").textContent = err.message;
    document.getElementById("audit-result").className = "danger-text";
  }
});

document.querySelectorAll("[data-copy]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = document.getElementById(btn.getAttribute("data-copy"));
    navigator.clipboard.writeText(target.textContent);
    showToast("Snippet copied!");
  });
});

document.getElementById("btn-save-token").addEventListener("click", () => {
  state.token = document.getElementById("auth-token-input").value.trim();
  localStorage.setItem("am_token", state.token);
  document.getElementById("auth-modal").classList.add("hidden");
  refreshAll();
});

applyTheme();
applySidebar();
applyLang();
refreshAll();
setInterval(() => {
  if (!document.hidden) refreshAll();
}, 5000);
