//! Core domain types, policies, configuration, errors, and hexagonal port traits.

pub mod config;
pub mod error;
pub mod policy;
pub mod ports;
pub mod types;

pub use config::{
    AgentMeshConfig, LlmProfileConfig, NodeConfig, NotificationConfig, QuicConfig, RelayConfig,
};
pub use error::{CoreError, Result};
pub use policy::{EgressPolicy, InboundMode};
pub use ports::{
    CellSandboxPort, LlmClient, LlmMessage, LlmRequest, LlmRole, SentinelPort, StorePort,
    TransportPort,
};
pub use types::{
    AgentId, ApprovalDecision, ApprovalRequest, ApprovalStatus, ApprovedOutboundMessage,
    AuditEvent, CellId, CellStatus, ConversationCellSpec, PeerRecord, PeerStatus, ProposedMessage,
    RiskLevel, SanitizedSummary, SentinelVerdict, TrustTier,
};
