use agentmesh_core::AgentId;
use agentmesh_crypto::{AdmissionTicket, HybridPublicBundle, RevokePeerNotice, SignedInviteProof};
use serde::{Deserialize, Serialize};

/// Maximum allowed relay frame payload size (256 KiB) to prevent memory DoS.
pub const MAX_RELAY_FRAME_BYTES: usize = 256 * 1024;

/// Proof attached to a forwarded opaque E2EE frame for edge admission control.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AdmissionProof {
    Ticket(AdmissionTicket),
    BootstrapInvite(SignedInviteProof),
}

/// Wire frames exchanged between AgentMesh nodes and the Blind Relay.
/// The relay NEVER decrypts or logs `opaque_payload`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RelayFrame {
    /// Register an active peer connection with the relay.
    Register {
        agent_id: AgentId,
        public_bundle: HybridPublicBundle,
    },
    /// Acknowledge successful registration.
    Registered { agent_id: AgentId },
    /// Forward an opaque E2EE payload to `to` if admission proof is valid and not revoked.
    Forward {
        from: AgentId,
        to: AgentId,
        admission: Box<AdmissionProof>,
        opaque_payload: Vec<u8>,
    },
    /// Delivered opaque E2EE payload from `from`.
    Deliver {
        from: AgentId,
        opaque_payload: Vec<u8>,
    },
    /// Signed revocation notice from `issuer_id` cutting off `revoked_peer_id` at the relay edge.
    RevokePeer(RevokePeerNotice),
    /// Explicit error response from relay.
    Error { code: String, message: String },
}

impl RelayFrame {
    pub fn to_msgpack(&self) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec(self)
    }

    pub fn from_msgpack(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_RELAY_FRAME_BYTES {
            return Err(format!(
                "frame exceeds max size ({MAX_RELAY_FRAME_BYTES} bytes)"
            ));
        }
        rmp_serde::from_slice(bytes).map_err(|e| format!("malformed relay frame: {e}"))
    }
}
