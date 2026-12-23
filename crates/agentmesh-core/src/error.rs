use thiserror::Error;

pub type Result<T> = std::result::Result<T, CoreError>;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid agent id: {0}")]
    InvalidAgentId(String),

    #[error("invite already used (replay detected)")]
    InviteAlreadyUsed,

    #[error("invite expired")]
    InviteExpired,

    #[error("peer is revoked: {0}")]
    PeerRevoked(String),

    #[error("peer not found: {0}")]
    PeerNotFound(String),

    #[error("approval not found: {0}")]
    ApprovalNotFound(String),

    #[error("admission ticket invalid or expired: {0}")]
    TicketInvalid(String),

    #[error("sentinel unavailable (fail-closed): {0}")]
    SentinelUnavailable(String),

    #[error("llm client error: {0}")]
    LlmError(String),

    #[error("transport error: {0}")]
    TransportError(String),

    #[error("storage error: {0}")]
    StoreError(String),

    #[error("serialization error: {0}")]
    SerializationError(String),

    #[error("configuration error: {0}")]
    ConfigError(String),

    #[error("cell terminated: {0}")]
    CellTerminated(String),
}
