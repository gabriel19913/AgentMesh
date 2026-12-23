use agentmesh_core::{
    AgentId, AgentMeshConfig, ApprovalDecision, AuditEvent, PeerRecord, PeerStatus, StorePort,
    TrustTier,
};
use agentmesh_crypto::{DEFAULT_INVITE_TTL_HOURS, HybridIdentity, InviteUri};
use agentmesh_store::SqliteStore;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use std::str::FromStr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

const INDEX_HTML: &str = include_str!("web/index.html");
const STYLE_CSS: &str = include_str!("web/style.css");
const APP_JS: &str = include_str!("web/app.js");
const LOGO_SVG: &str = include_str!("../../../docs/assets/logo.svg");

#[derive(Clone)]
pub struct DaemonState {
    pub identity: Arc<HybridIdentity>,
    pub store: SqliteStore,
    pub config: Arc<AgentMeshConfig>,
    pub bearer_token: Option<Arc<Zeroizing<String>>>,
}

impl DaemonState {
    fn check_auth(&self, headers: &HeaderMap) -> Result<(), Response> {
        let Some(expected) = &self.bearer_token else {
            return Ok(());
        };
        let provided = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));

        let Some(token) = provided else {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "missing bearer token" })),
            )
                .into_response());
        };

        let a = token.as_bytes();
        let b = expected.as_bytes();
        if a.len() != b.len() || !bool::from(a.ct_eq(b)) {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "invalid bearer token" })),
            )
                .into_response());
        }
        Ok(())
    }
}

pub fn build_router(state: DaemonState, serve_ui: bool) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/api/v1/status", get(api_status))
        .route("/api/v1/peers", get(api_list_peers))
        .route("/api/v1/peers/{agent_id}/revoke", post(api_revoke_peer))
        .route("/api/v1/invites/create", post(api_create_invite))
        .route("/api/v1/invites/accept", post(api_accept_invite))
        .route("/api/v1/approvals", get(api_list_approvals))
        .route(
            "/api/v1/approvals/{approval_id}/resolve",
            post(api_resolve_approval),
        )
        .route("/api/v1/audit/verify", get(api_verify_audit));

    if serve_ui {
        router = router
            .route("/", get(ui_index))
            .route("/assets/style.css", get(ui_css))
            .route("/assets/app.js", get(ui_js))
            .route("/assets/logo.svg", get(ui_logo));
    }

    router.with_state(state)
}

async fn ui_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn ui_css() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        STYLE_CSS,
    )
}

async fn ui_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        APP_JS,
    )
}

async fn ui_logo() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/svg+xml")], LOGO_SVG)
}

async fn healthz(State(state): State<DaemonState>) -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "agent_id": state.identity.agent_id().to_string()
    }))
}

async fn api_status(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    state.check_auth(&headers)?;
    let peers = state.store.list_peers().await.map_err(internal_err)?;
    let peers_active = peers
        .iter()
        .filter(|p| p.status == PeerStatus::Active)
        .count();
    let peers_revoked = peers
        .iter()
        .filter(|p| p.status == PeerStatus::Revoked)
        .count();
    let approvals = state
        .store
        .list_pending_approvals()
        .await
        .map_err(internal_err)?;
    let audit_entries = state
        .store
        .verify_audit_chain()
        .await
        .map_err(internal_err)?;

    Ok(Json(json!({
        "agent_id": state.identity.agent_id().to_string(),
        "display_name": state.config.node.display_name,
        "relay_url": state.config.relay.url,
        "quic_public_addr": state.config.quic.public_addr,
        "peers_active": peers_active,
        "peers_revoked": peers_revoked,
        "pending_approvals": approvals.len(),
        "audit_entries": audit_entries,
        "pq_suite": "Ed25519 + ML-DSA-65 / Noise_XX + ML-KEM-768",
        "auth_required": state.bearer_token.is_some()
    })))
}

async fn api_list_peers(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    state.check_auth(&headers)?;
    let peers = state.store.list_peers().await.map_err(internal_err)?;
    Ok(Json(json!({ "peers": peers })))
}

#[derive(Deserialize)]
struct RevokeBody {
    reason: Option<String>,
}

async fn api_revoke_peer(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(agent_id_str): Path<String>,
    Json(body): Json<RevokeBody>,
) -> Result<Json<Value>, Response> {
    state.check_auth(&headers)?;
    let peer_id = AgentId::from_str(&agent_id_str).map_err(bad_request)?;
    state
        .store
        .revoke_peer(peer_id, body.reason)
        .await
        .map_err(internal_err)?;
    state
        .store
        .append_audit(AuditEvent {
            event_type: "peer_revoked".into(),
            actor_id: Some(peer_id.to_string()),
            metadata_json: r#"{"source":"dashboard"}"#.into(),
            timestamp: Utc::now(),
        })
        .await
        .map_err(internal_err)?;

    Ok(Json(
        json!({ "revoked": true, "agent_id": peer_id.to_string() }),
    ))
}

#[derive(Deserialize)]
struct CreateInviteBody {
    tier: String,
    ttl_hours: Option<u64>,
    direct: Option<String>,
}

async fn api_create_invite(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(body): Json<CreateInviteBody>,
) -> Result<Json<Value>, Response> {
    state.check_auth(&headers)?;
    let trust_tier = TrustTier::from_str(&body.tier).map_err(bad_request)?;
    let ttl_hours = body.ttl_hours.unwrap_or(DEFAULT_INVITE_TTL_HOURS);
    let direct = body
        .direct
        .filter(|s| !s.trim().is_empty())
        .or_else(|| state.config.quic.public_addr.clone());

    let invite = InviteUri::create(
        &state.identity,
        trust_tier,
        state.config.relay.url.clone(),
        direct,
        ttl_hours,
    );
    let uri = invite.to_uri_string().map_err(internal_err)?;
    state
        .store
        .record_invite_created(&invite.nonce_hex, trust_tier, invite.expires_at)
        .await
        .map_err(internal_err)?;

    Ok(Json(json!({
        "invite_uri": uri,
        "expires_at": invite.expires_at,
        "trust_tier": trust_tier
    })))
}

#[derive(Deserialize)]
struct AcceptInviteBody {
    uri: String,
    name: Option<String>,
}

async fn api_accept_invite(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(body): Json<AcceptInviteBody>,
) -> Result<Json<Value>, Response> {
    state.check_auth(&headers)?;
    let now = Utc::now().timestamp();
    let parsed = InviteUri::parse_and_verify(body.uri.trim(), now).map_err(bad_request)?;
    state
        .store
        .consume_invite_nonce(&parsed.nonce_hex, parsed.peer_id)
        .await
        .map_err(bad_request)?;

    let public_bundle_json = serde_json::to_string(&parsed.public_bundle).map_err(internal_err)?;
    let record = PeerRecord {
        agent_id: parsed.peer_id,
        display_name: body.name.filter(|s| !s.trim().is_empty()),
        trust_tier: parsed.trust_tier,
        public_bundle_json,
        relay_url: Some(parsed.relay_url),
        direct_addr: parsed.direct_addr,
        status: PeerStatus::Active,
        created_at: Utc::now(),
        revoked_at: None,
    };
    state
        .store
        .upsert_peer(record)
        .await
        .map_err(internal_err)?;
    state
        .store
        .append_audit(AuditEvent {
            event_type: "invite_accepted".into(),
            actor_id: Some(parsed.peer_id.to_string()),
            metadata_json: format!(r#"{{"tier":"{}","source":"dashboard"}}"#, parsed.trust_tier),
            timestamp: Utc::now(),
        })
        .await
        .map_err(internal_err)?;

    Ok(Json(json!({
        "paired": true,
        "peer_id": parsed.peer_id.to_string(),
        "trust_tier": parsed.trust_tier
    })))
}

async fn api_list_approvals(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    state.check_auth(&headers)?;
    let approvals = state
        .store
        .list_pending_approvals()
        .await
        .map_err(internal_err)?;
    Ok(Json(json!({ "approvals": approvals })))
}

#[derive(Deserialize)]
struct ResolveApprovalBody {
    decision: String,
    reason: Option<String>,
}

async fn api_resolve_approval(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(approval_id_str): Path<String>,
    Json(body): Json<ResolveApprovalBody>,
) -> Result<Json<Value>, Response> {
    state.check_auth(&headers)?;
    let id = Uuid::from_str(&approval_id_str).map_err(bad_request)?;
    let decision = match body.decision.as_str() {
        "approve" => ApprovalDecision::Approve,
        "reject" => ApprovalDecision::Reject {
            reason: body.reason,
        },
        other => {
            return Err(bad_request(format!(
                "invalid decision '{other}'; expected 'approve' or 'reject'"
            )));
        }
    };
    let resolved = state
        .store
        .resolve_approval(id, decision)
        .await
        .map_err(bad_request)?;
    state
        .store
        .append_audit(AuditEvent {
            event_type: "approval_resolved".into(),
            actor_id: Some(resolved.peer_id.to_string()),
            metadata_json: format!(r#"{{"approval_id":"{}"}}"#, resolved.approval_id),
            timestamp: Utc::now(),
        })
        .await
        .map_err(internal_err)?;

    Ok(Json(json!({ "approval": resolved })))
}

async fn api_verify_audit(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    state.check_auth(&headers)?;
    let entries = state
        .store
        .verify_audit_chain()
        .await
        .map_err(internal_err)?;
    Ok(Json(json!({ "valid": true, "entries": entries })))
}

fn bad_request(err: impl std::fmt::Display) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": err.to_string() })),
    )
        .into_response()
}

fn internal_err(err: impl std::fmt::Display) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": err.to_string() })),
    )
        .into_response()
}
