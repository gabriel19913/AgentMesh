use agentmesh_core::{
    AgentId, ApprovalDecision, ApprovalRequest, CellId, PeerRecord, Result, SanitizedSummary,
    TrustTier,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::str::FromStr;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;

/// Backend trait implemented by the local daemon or remote HTTP daemon proxy.
#[async_trait]
pub trait McpBackend: Send + Sync {
    async fn list_peers(&self) -> Result<Vec<PeerRecord>>;
    async fn create_invite(&self, trust_tier: TrustTier, ttl_hours: u64) -> Result<String>;
    async fn start_negotiation(
        &self,
        peer_id: AgentId,
        goal: String,
        context_snapshot: String,
        policy_id: Option<String>,
    ) -> Result<SanitizedSummary>;
    async fn get_negotiation_status(&self, cell_id: CellId) -> Result<Option<SanitizedSummary>>;
    async fn pending_approvals(&self) -> Result<Vec<ApprovalRequest>>;
    async fn resolve_approval(
        &self,
        approval_id: Uuid,
        decision: ApprovalDecision,
    ) -> Result<ApprovalRequest>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
}

/// MCP JSON-RPC 2.0 dispatcher implementing the 6 required `mesh_*` tools (FR-10).
#[derive(Clone)]
pub struct McpServer {
    backend: Arc<dyn McpBackend>,
}

impl McpServer {
    pub fn new(backend: Arc<dyn McpBackend>) -> Self {
        Self { backend }
    }

    pub fn tool_definitions() -> Value {
        json!([
            {
                "name": "mesh_list_peers",
                "description": "List trusted AgentMesh peers, connection status, and TrustTier.",
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
            },
            {
                "name": "mesh_create_invite",
                "description": "Generate a single-use signed AgentMesh invite URI.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "trust_tier": { "type": "string", "enum": ["trusted_partner", "friend", "colleague", "external"] },
                        "ttl_hours": { "type": "integer", "default": 168 }
                    },
                    "required": ["trust_tier"]
                }
            },
            {
                "name": "mesh_start_negotiation",
                "description": "Start an isolated ConversationCell negotiation with a paired peer.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "peer_id": { "type": "string" },
                        "goal": { "type": "string" },
                        "context_snapshot": { "type": "string" },
                        "policy_id": { "type": "string" }
                    },
                    "required": ["peer_id", "goal", "context_snapshot"]
                }
            },
            {
                "name": "mesh_get_negotiation_status",
                "description": "Get sanitized status and summary of a ConversationCell (never raw untrusted peer text).",
                "inputSchema": {
                    "type": "object",
                    "properties": { "cell_id": { "type": "string" } },
                    "required": ["cell_id"]
                }
            },
            {
                "name": "mesh_pending_approvals",
                "description": "List outbound messages held by the Sentinel Gate awaiting human approval.",
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
            },
            {
                "name": "mesh_resolve_approval",
                "description": "Approve or reject a Sentinel-escalated message.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "approval_id": { "type": "string" },
                        "decision": { "type": "string", "enum": ["approve", "reject"] },
                        "reason": { "type": "string" }
                    },
                    "required": ["approval_id", "decision"]
                }
            }
        ])
    }

    pub async fn handle_request(&self, req: JsonRpcRequest) -> JsonRpcResponse {
        let id = req.id.clone().unwrap_or(Value::Null);
        match req.method.as_str() {
            "initialize" => JsonRpcResponse {
                jsonrpc: "2.0".into(),
                id,
                result: Some(json!({
                    "protocolVersion": "2024-11-05",
                    "serverInfo": { "name": "agentmesh-mcp", "version": env!("CARGO_PKG_VERSION") },
                    "capabilities": { "tools": {} }
                })),
                error: None,
            },
            "tools/list" => JsonRpcResponse {
                jsonrpc: "2.0".into(),
                id,
                result: Some(json!({ "tools": Self::tool_definitions() })),
                error: None,
            },
            "tools/call" => self.handle_tool_call(id, &req.params).await,
            other => JsonRpcResponse {
                jsonrpc: "2.0".into(),
                id,
                result: None,
                error: Some(
                    json!({ "code": -32601, "message": format!("method not found: {other}") }),
                ),
            },
        }
    }

    async fn handle_tool_call(&self, id: Value, params: &Value) -> JsonRpcResponse {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return Self::err_resp(id, -32602, "missing tool name");
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let outcome: std::result::Result<Value, String> = match name {
            "mesh_list_peers" => self
                .backend
                .list_peers()
                .await
                .map(|p| json!({ "peers": p }))
                .map_err(|e| e.to_string()),
            "mesh_create_invite" => {
                let tier_str = args
                    .get("trust_tier")
                    .and_then(Value::as_str)
                    .unwrap_or("external");
                let ttl = args.get("ttl_hours").and_then(Value::as_u64).unwrap_or(168);
                match TrustTier::from_str(tier_str) {
                    Ok(tier) => self
                        .backend
                        .create_invite(tier, ttl)
                        .await
                        .map(|uri| json!({ "invite_uri": uri }))
                        .map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                }
            }
            "mesh_start_negotiation" => {
                let peer_s = args.get("peer_id").and_then(Value::as_str).unwrap_or("");
                let goal = args
                    .get("goal")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let snapshot = args
                    .get("context_snapshot")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let policy_id = args
                    .get("policy_id")
                    .and_then(Value::as_str)
                    .map(String::from);
                match AgentId::from_str(peer_s) {
                    Ok(peer_id) => self
                        .backend
                        .start_negotiation(peer_id, goal, snapshot, policy_id)
                        .await
                        .map(|s| json!(s))
                        .map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                }
            }
            "mesh_get_negotiation_status" => {
                let cell_s = args.get("cell_id").and_then(Value::as_str).unwrap_or("");
                match Uuid::from_str(cell_s) {
                    Ok(u) => self
                        .backend
                        .get_negotiation_status(CellId(u))
                        .await
                        .map(|s| json!({ "status": s }))
                        .map_err(|e| e.to_string()),
                    Err(e) => Err(format!("invalid cell_id: {e}")),
                }
            }
            "mesh_pending_approvals" => self
                .backend
                .pending_approvals()
                .await
                .map(|list| json!({ "approvals": list }))
                .map_err(|e| e.to_string()),
            "mesh_resolve_approval" => {
                let id_s = args
                    .get("approval_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let dec_s = args.get("decision").and_then(Value::as_str).unwrap_or("");
                let reason = args.get("reason").and_then(Value::as_str).map(String::from);
                let decision = match dec_s {
                    "approve" => Ok(ApprovalDecision::Approve),
                    "reject" => Ok(ApprovalDecision::Reject { reason }),
                    _ => Err("decision must be 'approve' or 'reject'".to_string()),
                };
                match (Uuid::from_str(id_s), decision) {
                    (Ok(uuid), Ok(dec)) => self
                        .backend
                        .resolve_approval(uuid, dec)
                        .await
                        .map(|r| json!(r))
                        .map_err(|e| e.to_string()),
                    (Err(e), _) => Err(format!("invalid approval_id: {e}")),
                    (_, Err(e)) => Err(e),
                }
            }
            _ => Err(format!("unknown tool: {name}")),
        };

        match outcome {
            Ok(val) => JsonRpcResponse {
                jsonrpc: "2.0".into(),
                id,
                result: Some(json!({
                    "content": [{ "type": "text", "text": val.to_string() }]
                })),
                error: None,
            },
            Err(msg) => Self::err_resp(id, -32000, &msg),
        }
    }

    fn err_resp(id: Value, code: i32, message: &str) -> JsonRpcResponse {
        JsonRpcResponse {
            jsonrpc: "2.0".into(),
            id,
            result: None,
            error: Some(json!({ "code": code, "message": message })),
        }
    }

    /// Run line-delimited JSON-RPC 2.0 loop over stdin/stdout (`agentmesh mcp`).
    pub async fn run_stdio(&self) -> std::io::Result<()> {
        let stdin = tokio::io::stdin();
        let mut stdout = tokio::io::stdout();
        let mut lines = BufReader::new(stdin).lines();

        while let Some(line) = lines.next_line().await? {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let resp = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
                Ok(req) => self.handle_request(req).await,
                Err(e) => Self::err_resp(Value::Null, -32700, &format!("parse error: {e}")),
            };
            if let Ok(encoded) = serde_json::to_string(&resp) {
                stdout.write_all(encoded.as_bytes()).await?;
                stdout.write_all(b"\n").await?;
                stdout.flush().await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyBackend;

    #[async_trait]
    impl McpBackend for DummyBackend {
        async fn list_peers(&self) -> Result<Vec<PeerRecord>> {
            Ok(vec![])
        }
        async fn create_invite(&self, _tier: TrustTier, _ttl: u64) -> Result<String> {
            Ok("agentmesh://invite?v=1&test=1".into())
        }
        async fn start_negotiation(
            &self,
            _peer: AgentId,
            _goal: String,
            _snap: String,
            _pol: Option<String>,
        ) -> Result<SanitizedSummary> {
            Err(agentmesh_core::CoreError::PeerNotFound("none".into()))
        }
        async fn get_negotiation_status(&self, _id: CellId) -> Result<Option<SanitizedSummary>> {
            Ok(None)
        }
        async fn pending_approvals(&self) -> Result<Vec<ApprovalRequest>> {
            Ok(vec![])
        }
        async fn resolve_approval(
            &self,
            id: Uuid,
            _d: ApprovalDecision,
        ) -> Result<ApprovalRequest> {
            Err(agentmesh_core::CoreError::ApprovalNotFound(id.to_string()))
        }
    }

    #[tokio::test]
    async fn mcp_lists_all_six_tools_and_handles_calls() {
        let srv = McpServer::new(Arc::new(DummyBackend));
        let list = srv
            .handle_request(JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(json!(1)),
                method: "tools/list".into(),
                params: Value::Null,
            })
            .await;
        let tools = list
            .result
            .expect("result")
            .get("tools")
            .and_then(Value::as_array)
            .expect("tools array")
            .len();
        assert_eq!(tools, 6);

        let inv = srv
            .handle_request(JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(json!(2)),
                method: "tools/call".into(),
                params: json!({
                    "name": "mesh_create_invite",
                    "arguments": { "trust_tier": "friend", "ttl_hours": 24 }
                }),
            })
            .await;
        assert!(inv.error.is_none());
        assert!(inv.result.is_some());
    }
}
