use thiserror::Error;

pub type Result<T> = std::result::Result<T, CryptoError>;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid key material: {0}")]
    InvalidKey(String),

    #[error("signature verification failed: {0}")]
    SignatureInvalid(String),

    #[error("invite uri invalid: {0}")]
    InvalidInvite(String),

    #[error("invite expired")]
    InviteExpired,

    #[error("invite already used")]
    InviteAlreadyUsed,

    #[error("admission ticket invalid: {0}")]
    TicketInvalid(String),

    #[error("admission ticket expired")]
    TicketExpired,

    #[error("keystore error: {0}")]
    KeyStoreError(String),

    #[error("aead encryption/decryption failed")]
    AeadError,

    #[error("serialization error: {0}")]
    Serialization(String),
}
