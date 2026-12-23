use crate::error::CoreError;
use crate::policy::EgressPolicy;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

/// Unique peer identifier derived from SHA-256 of the peer's hybrid signing public keys.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AgentId([u8; 32]);

impl AgentId {
    pub const PREFIX: &'static str = "am_";

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for AgentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", Self::PREFIX, hex::encode(self.0))
    }
}

impl fmt::Debug for AgentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AgentId({})", self)
    }
}

impl FromStr for AgentId {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let hex_part = s.strip_prefix(Self::PREFIX).unwrap_or(s);
        let bytes = hex::decode(hex_part)
            .map_err(|e| CoreError::InvalidAgentId(format!("invalid hex: {e}")))?;
        let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
            CoreError::InvalidAgentId(format!("expected 32 bytes, got {}", v.len()))
        })?;
        Ok(Self(arr))
    }
}

impl Serialize for AgentId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for AgentId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Self::from_str(&s).map_err(serde::de::Error::custom)
    }
}

/// Unique identifier for an isolated ConversationCell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CellId(pub Uuid);

impl CellId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for CellId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for CellId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Explicit trust tier assigned to each paired peer (FR-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    TrustedPartner,
    Friend,
    Colleague,
    External,
}

impl fmt::Display for TrustTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TrustedPartner => write!(f, "trusted_partner"),
            Self::Friend => write!(f, "friend"),
            Self::Colleague => write!(f, "colleague"),
            Self::External => write!(f, "external"),
        }
    }
}

impl FromStr for TrustTier {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "trusted_partner" | "trusted-partner" | "trustedpartner" => Ok(Self::TrustedPartner),
            "friend" => Ok(Self::Friend),
            "colleague" => Ok(Self::Colleague),
            "external" => Ok(Self::External),
            other => Err(CoreError::ConfigError(format!(
                "unknown trust tier: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerStatus {
    Active,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRecord {
    pub agent_id: AgentId,
    pub display_name: Option<String>,
    pub trust_tier: TrustTier,
    pub public_bundle_json: String,
    pub relay_url: Option<String>,
    pub direct_addr: Option<String>,
    pub status: PeerStatus,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Specification for an isolated ConversationCell (FR-07).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationCellSpec {
    pub cell_id: CellId,
    pub peer_id: AgentId,
    pub trust_tier: TrustTier,
    pub task_goal: String,
    pub context_snapshot: String,
    pub egress_policy: EgressPolicy,
    pub turn_budget: u32,
    pub timeout_secs: u64,
}

impl ConversationCellSpec {
    pub const DEFAULT_TURN_BUDGET: u32 = 10;
    pub const DEFAULT_TIMEOUT_SECS: u64 = 900; // 15 minutes (EC-05)
}

/// Draft message produced by a ConversationCell before Sentinel Gate review (FR-08).
#[derive(Clone, Serialize, Deserialize)]
pub struct ProposedMessage {
    pub cell_id: CellId,
    pub turn_index: u32,
    pub content: String,
}

impl fmt::Debug for ProposedMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProposedMessage")
            .field("cell_id", &self.cell_id)
            .field("turn_index", &self.turn_index)
            .field("content_len", &self.content.len())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

/// Verdict returned by the 2-stage Sentinel Gate (FR-08, SDD Section 2.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum SentinelVerdict {
    Allow {
        sanitized_text: String,
    },
    Revise {
        reason: String,
        guidance: String,
    },
    EscalateToHuman {
        risk_level: RiskLevel,
        reason: String,
    },
    BlockAndTerminate {
        reason: String,
    },
}

/// Compile-time capability token guaranteeing a message passed Sentinel Allow or human approval.
#[derive(Clone)]
pub struct ApprovedOutboundMessage {
    cell_id: CellId,
    turn_index: u32,
    sanitized_text: String,
}

impl ApprovedOutboundMessage {
    /// Construct only when Sentinel returned `Allow`.
    pub fn from_sentinel_verdict(
        cell_id: CellId,
        turn_index: u32,
        verdict: &SentinelVerdict,
    ) -> Option<Self> {
        match verdict {
            SentinelVerdict::Allow { sanitized_text } => Some(Self {
                cell_id,
                turn_index,
                sanitized_text: sanitized_text.clone(),
            }),
            _ => None,
        }
    }

    /// Construct only when a human explicitly approved a retained message.
    pub fn from_human_approval(
        cell_id: CellId,
        turn_index: u32,
        sanitized_text: String,
        decision: &ApprovalDecision,
    ) -> Option<Self> {
        match decision {
            ApprovalDecision::Approve => Some(Self {
                cell_id,
                turn_index,
                sanitized_text,
            }),
            ApprovalDecision::Reject { .. } => None,
        }
    }

    pub const fn cell_id(&self) -> CellId {
        self.cell_id
    }

    pub const fn turn_index(&self) -> u32 {
        self.turn_index
    }

    pub fn text(&self) -> &str {
        &self.sanitized_text
    }
}

impl fmt::Debug for ApprovedOutboundMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovedOutboundMessage")
            .field("cell_id", &self.cell_id)
            .field("turn_index", &self.turn_index)
            .field("text_len", &self.sanitized_text.len())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CellStatus {
    PendingApproval,
    Running,
    Paused,
    WaitingHumanApproval,
    Completed,
    Expired,
    Terminated,
    Revoked,
}

/// Safe summary returned to the main agent (never raw untrusted peer transcripts).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizedSummary {
    pub cell_id: CellId,
    pub peer_id: AgentId,
    pub status: CellStatus,
    pub turns_used: u32,
    pub turn_budget: u32,
    pub summary: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approve,
    Reject { reason: Option<String> },
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub approval_id: Uuid,
    pub cell_id: CellId,
    pub peer_id: AgentId,
    pub risk_level: RiskLevel,
    pub reason: String,
    pub proposed_text: String,
    pub status: ApprovalStatus,
    pub created_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for ApprovalRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalRequest")
            .field("approval_id", &self.approval_id)
            .field("cell_id", &self.cell_id)
            .field("peer_id", &self.peer_id)
            .field("risk_level", &self.risk_level)
            .field("status", &self.status)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub event_type: String,
    pub actor_id: Option<String>,
    pub metadata_json: String,
    pub timestamp: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_id_roundtrip_json_and_str() {
        let id = AgentId::from_bytes([0xAB; 32]);
        let s = id.to_string();
        assert!(s.starts_with("am_"));
        let parsed: AgentId = s.parse().expect("valid agent id");
        assert_eq!(id, parsed);

        let json = serde_json::to_string(&id).expect("serialize");
        let back: AgentId = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(id, back);
    }

    #[test]
    fn approved_outbound_enforces_verdict() {
        let cell_id = CellId::new();
        let allow = SentinelVerdict::Allow {
            sanitized_text: "Hello peer".into(),
        };
        let blocked = SentinelVerdict::BlockAndTerminate {
            reason: "secret detected".into(),
        };
        assert!(ApprovedOutboundMessage::from_sentinel_verdict(cell_id, 1, &allow).is_some());
        assert!(ApprovedOutboundMessage::from_sentinel_verdict(cell_id, 1, &blocked).is_none());
    }
}
