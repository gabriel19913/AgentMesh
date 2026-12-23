//! Hybrid post-quantum transport engine:
//! `Noise_XX` + `ML-KEM-768` + `ChaCha20-Poly1305` with automatic rekeying,
//! Blind Relay WebSocket client, Direct QUIC transport, and 5-minute ticket enforcement.

pub mod handshake;
pub mod quic_direct;
pub mod session;
pub mod ticket_manager;
pub mod ws_relay;

pub use handshake::{
    HandshakeInitiator, HandshakeMessage1, HandshakeMessage2, HandshakeMessage3, HandshakeResponder,
};
pub use session::{HybridSession, REKEY_MSG_LIMIT, REKEY_SECS};
pub use ticket_manager::{TicketManager, TicketStatus};
