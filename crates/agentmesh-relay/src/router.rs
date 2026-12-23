use crate::protocol::{AdmissionProof, MAX_RELAY_FRAME_BYTES, RelayFrame};
use agentmesh_core::AgentId;
use agentmesh_crypto::HybridPublicBundle;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::{RwLock, mpsc};
use tracing::{info, warn};

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub max_connections_per_ip: usize,
    pub max_frame_bytes: usize,
    pub private_allowlist: Option<HashSet<AgentId>>,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            max_connections_per_ip: 16,
            max_frame_bytes: MAX_RELAY_FRAME_BYTES,
            private_allowlist: None,
        }
    }
}

struct PeerHandle {
    tx: mpsc::Sender<Vec<u8>>,
    public_bundle: HybridPublicBundle,
}

#[derive(Default)]
struct RelayStateInner {
    peers: HashMap<AgentId, PeerHandle>,
    /// Set of `(issuer_id, revoked_peer_id)` blocked at the relay edge (FR-06).
    revocations: HashSet<(AgentId, AgentId)>,
    ip_counts: HashMap<IpAddr, usize>,
}

#[derive(Clone)]
pub struct RelayServer {
    config: Arc<RelayConfig>,
    inner: Arc<RwLock<RelayStateInner>>,
}

impl RelayServer {
    pub fn new(config: RelayConfig) -> Self {
        Self {
            config: Arc::new(config),
            inner: Arc::new(RwLock::new(RelayStateInner::default())),
        }
    }

    pub async fn active_peer_count(&self) -> usize {
        self.inner.read().await.peers.len()
    }
}

pub fn build_router(server: RelayServer) -> Router {
    Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/ws", get(ws_handler))
        .with_state(server)
}

async fn healthz_handler(State(server): State<RelayServer>) -> impl IntoResponse {
    let peers = server.active_peer_count().await;
    Json(json!({
        "status": "ok",
        "active_peers": peers
    }))
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(server): State<RelayServer>,
) -> impl IntoResponse {
    let ip = addr.ip();
    {
        let mut inner = server.inner.write().await;
        let count = inner.ip_counts.entry(ip).or_insert(0);
        if *count >= server.config.max_connections_per_ip {
            warn!(%ip, "connection rejected: max_connections_per_ip reached");
            return axum::http::StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        *count += 1;
    }

    ws.max_frame_size(server.config.max_frame_bytes)
        .on_upgrade(move |socket| handle_socket(socket, ip, server))
}

async fn handle_socket(socket: WebSocket, ip: IpAddr, server: RelayServer) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);

    let send_task = tokio::spawn(async move {
        while let Some(bytes) = rx.recv().await {
            if ws_tx.send(Message::Binary(bytes.into())).await.is_err() {
                break;
            }
        }
    });

    let mut registered_id: Option<AgentId> = None;

    while let Some(Ok(msg)) = ws_rx.next().await {
        let data = match msg {
            Message::Binary(b) => b.to_vec(),
            Message::Close(_) => break,
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Text(_) => {
                let _ = send_error(&tx, "MALFORMED_FRAME", "binary msgpack frames required").await;
                continue;
            }
        };

        let frame = match RelayFrame::from_msgpack(&data) {
            Ok(f) => f,
            Err(e) => {
                let _ = send_error(&tx, "MALFORMED_FRAME", &e).await;
                continue;
            }
        };

        match frame {
            RelayFrame::Register {
                agent_id,
                public_bundle,
            } => {
                if public_bundle.derive_agent_id() != agent_id {
                    let _ = send_error(&tx, "INVALID_IDENTITY", "agent_id mismatch").await;
                    break;
                }
                if let Some(allowlist) = &server.config.private_allowlist {
                    if !allowlist.contains(&agent_id) {
                        let _ =
                            send_error(&tx, "UNAUTHORIZED", "peer not in relay allowlist").await;
                        break;
                    }
                }
                {
                    let mut inner = server.inner.write().await;
                    inner.peers.insert(
                        agent_id,
                        PeerHandle {
                            tx: tx.clone(),
                            public_bundle,
                        },
                    );
                }
                registered_id = Some(agent_id);
                info!(%agent_id, "peer registered on blind relay");
                if let Ok(ack) = (RelayFrame::Registered { agent_id }).to_msgpack() {
                    let _ = tx.send(ack).await;
                }
            }
            RelayFrame::Forward {
                from,
                to,
                admission,
                opaque_payload,
            } => {
                if registered_id != Some(from) {
                    let _ = send_error(&tx, "UNREGISTERED", "register before forwarding").await;
                    continue;
                }
                let inner = server.inner.read().await;
                if inner.revocations.contains(&(to, from)) {
                    let _ =
                        send_error(&tx, "PEER_REVOKED", "connection revoked by target peer").await;
                    continue;
                }
                let Some(target) = inner.peers.get(&to) else {
                    let _ = send_error(&tx, "PEER_OFFLINE", "target peer is not connected").await;
                    continue;
                };

                let now = Utc::now().timestamp();
                let admitted = match &admission {
                    AdmissionProof::Ticket(ticket) => {
                        ticket.issuer_id == to
                            && ticket.subject_id == from
                            && ticket.verify(&target.public_bundle, now).is_ok()
                    }
                    AdmissionProof::BootstrapInvite(proof) => {
                        proof.peer_id == to
                            && now <= proof.expires_at
                            && proof.public_bundle == target.public_bundle
                    }
                };

                if !admitted {
                    let _ = send_error(
                        &tx,
                        "ADMISSION_DENIED",
                        "invalid or expired admission proof",
                    )
                    .await;
                    continue;
                }

                if let Ok(deliver) = (RelayFrame::Deliver {
                    from,
                    opaque_payload,
                })
                .to_msgpack()
                {
                    let _ = target.tx.send(deliver).await;
                }
            }
            RelayFrame::RevokePeer(notice) => {
                if registered_id != Some(notice.issuer_id) {
                    let _ = send_error(&tx, "UNAUTHORIZED", "revocation issuer mismatch").await;
                    continue;
                }
                let mut inner = server.inner.write().await;
                let valid = inner
                    .peers
                    .get(&notice.issuer_id)
                    .is_some_and(|p| notice.verify(&p.public_bundle).is_ok());
                if valid {
                    inner
                        .revocations
                        .insert((notice.issuer_id, notice.revoked_peer_id));
                    info!(
                        issuer = %notice.issuer_id,
                        revoked = %notice.revoked_peer_id,
                        "edge revocation recorded on blind relay"
                    );
                } else {
                    let _ =
                        send_error(&tx, "INVALID_SIGNATURE", "revocation signature invalid").await;
                }
            }
            _ => {
                let _ = send_error(&tx, "UNEXPECTED_FRAME", "unexpected client frame").await;
            }
        }
    }

    send_task.abort();
    let mut inner = server.inner.write().await;
    if let Some(id) = registered_id {
        inner.peers.remove(&id);
    }
    if let Some(count) = inner.ip_counts.get_mut(&ip) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            inner.ip_counts.remove(&ip);
        }
    }
}

async fn send_error(tx: &mpsc::Sender<Vec<u8>>, code: &str, message: &str) {
    if let Ok(bytes) = (RelayFrame::Error {
        code: code.to_string(),
        message: message.to_string(),
    })
    .to_msgpack()
    {
        let _ = tx.send(bytes).await;
    }
}
