use crate::error::Result;
use crate::types::{
    AgentId, ApprovalDecision, ApprovalRequest, ApprovedOutboundMessage, AuditEvent, CellId,
    ConversationCellSpec, PeerRecord, ProposedMessage, SentinelVerdict, TrustTier,
};
use async_trait::async_trait;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LlmRole {
    System,
    User,
    Assistant,
}

#[derive(Debug, Clone)]
pub struct LlmMessage {
    pub role: LlmRole,
    pub content: String,
}

#[derive(Debug, Clone)]
pub struct LlmRequest {
    pub messages: Vec<LlmMessage>,
    pub json_mode: bool,
    pub max_tokens: u32,
}

/// Port for OpenAI-compatible / Ollama LLM providers (Cell LLM & Sentinel Stage 2).
#[async_trait]
pub trait LlmClient: Send + Sync {
    async fn complete(&self, request: LlmRequest) -> Result<String>;
}

/// Port for the 2-stage fail-closed Sentinel Gate (FR-08).
#[async_trait]
pub trait SentinelPort: Send + Sync {
    async fn review(
        &self,
        cell: &ConversationCellSpec,
        proposed: &ProposedMessage,
    ) -> Result<SentinelVerdict>;
}

/// Port for encrypted peer-to-peer / blind-relay transport (FR-04, FR-05, FR-06).
#[async_trait]
pub trait TransportPort: Send + Sync {
    async fn send_approved(&self, peer_id: AgentId, message: ApprovedOutboundMessage)
    -> Result<()>;
    async fn disconnect_peer(&self, peer_id: AgentId) -> Result<()>;
}

/// Port for local encrypted persistence and tamper-evident audit logging (FR-03, FR-06).
#[async_trait]
pub trait StorePort: Send + Sync {
    async fn upsert_peer(&self, peer: PeerRecord) -> Result<()>;
    async fn get_peer(&self, agent_id: AgentId) -> Result<Option<PeerRecord>>;
    async fn list_peers(&self) -> Result<Vec<PeerRecord>>;
    async fn revoke_peer(&self, agent_id: AgentId, reason: Option<String>) -> Result<()>;
    async fn is_peer_revoked(&self, agent_id: AgentId) -> Result<bool>;

    async fn record_invite_created(
        &self,
        nonce_hex: &str,
        trust_tier: TrustTier,
        expires_at: i64,
    ) -> Result<()>;
    async fn consume_invite_nonce(&self, nonce_hex: &str, used_by: AgentId) -> Result<()>;

    async fn create_approval(&self, req: ApprovalRequest) -> Result<()>;
    async fn list_pending_approvals(&self) -> Result<Vec<ApprovalRequest>>;
    async fn resolve_approval(
        &self,
        approval_id: Uuid,
        decision: ApprovalDecision,
    ) -> Result<ApprovalRequest>;

    async fn append_audit(&self, event: AuditEvent) -> Result<()>;
    async fn verify_audit_chain(&self) -> Result<u64>;
}

/// Port for executing a ConversationCell turn inside a logical or container sandbox (T-11 / T-14).
#[async_trait]
pub trait CellSandboxPort: Send + Sync {
    async fn propose_turn(
        &self,
        cell: &ConversationCellSpec,
        transcript: &[LlmMessage],
        turn_index: u32,
    ) -> Result<ProposedMessage>;

    async fn cleanup(&self, cell_id: CellId) -> Result<()>;
}
