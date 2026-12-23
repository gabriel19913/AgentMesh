//! Hybrid post-quantum cryptography (Ed25519 + ML-DSA-65, X25519 + ML-KEM-768),
//! single-use invites, 5-minute admission tickets, and headless/keychain keystore.

pub mod error;
pub mod identity;
pub mod invite;
pub mod keystore;
pub mod ticket;

pub use error::{CryptoError, Result};
pub use identity::{HybridIdentity, HybridPublicBundle, HybridSignature};
pub use invite::{DEFAULT_INVITE_TTL_HOURS, InviteUri, SignedInviteProof};
pub use keystore::KeyStore;
pub use ticket::{AdmissionTicket, DEFAULT_TICKET_TTL_SECS, RevokePeerNotice};
