use crate::error::{CryptoError, Result};
use crate::identity::{HybridIdentity, HybridPublicBundle, HybridSignature};
use agentmesh_core::AgentId;
use chrono::Utc;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

const TICKET_SIG_DOMAIN: &[u8] = b"agentmesh-admission-ticket-v1";
const REVOKE_SIG_DOMAIN: &[u8] = b"agentmesh-revoke-peer-v1";

pub const DEFAULT_TICKET_TTL_SECS: i64 = 300; // 5 minutes (FR-05)
pub const TICKET_RENEWAL_LEAD_SECS: i64 = 60; // Renew at 4 minutes

/// Short-lived (5 min) Kerberos-style admission ticket issued by the target peer (FR-05).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdmissionTicket {
    pub ticket_id: String,
    pub issuer_id: AgentId,
    pub subject_id: AgentId,
    pub issued_at: i64,
    pub expires_at: i64,
    pub signature: HybridSignature,
}

impl AdmissionTicket {
    fn canonical_bytes(
        ticket_id: &str,
        issuer_id: &AgentId,
        subject_id: &AgentId,
        issued_at: i64,
        expires_at: i64,
    ) -> Vec<u8> {
        format!("{ticket_id}|{issuer_id}|{subject_id}|{issued_at}|{expires_at}").into_bytes()
    }

    pub fn issue(issuer: &HybridIdentity, subject_id: AgentId, ttl_secs: i64) -> Self {
        let mut id_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut id_bytes);
        let ticket_id = hex::encode(id_bytes);
        let issued_at = Utc::now().timestamp();
        let expires_at = issued_at + ttl_secs;
        let issuer_id = issuer.agent_id();

        let msg = Self::canonical_bytes(&ticket_id, &issuer_id, &subject_id, issued_at, expires_at);
        let signature = issuer.sign(TICKET_SIG_DOMAIN, &msg);

        Self {
            ticket_id,
            issuer_id,
            subject_id,
            issued_at,
            expires_at,
            signature,
        }
    }

    pub fn verify(&self, issuer_keys: &HybridPublicBundle, now_unix: i64) -> Result<()> {
        if issuer_keys.derive_agent_id() != self.issuer_id {
            return Err(CryptoError::TicketInvalid(
                "issuer keys do not match issuer_id".into(),
            ));
        }
        if now_unix > self.expires_at {
            return Err(CryptoError::TicketExpired);
        }
        let msg = Self::canonical_bytes(
            &self.ticket_id,
            &self.issuer_id,
            &self.subject_id,
            self.issued_at,
            self.expires_at,
        );
        issuer_keys.verify(TICKET_SIG_DOMAIN, &msg, &self.signature)
    }

    /// Returns true when the ticket has <= 60s remaining (i.e., 4 minutes elapsed on a 5m ticket).
    pub const fn needs_renewal(&self, now_unix: i64) -> bool {
        now_unix + TICKET_RENEWAL_LEAD_SECS >= self.expires_at
    }
}

/// Signed revocation notice sent by a peer to the Blind Relay to immediately cut off a peer (FR-06).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokePeerNotice {
    pub issuer_id: AgentId,
    pub revoked_peer_id: AgentId,
    pub revoked_at: i64,
    pub signature: HybridSignature,
}

impl RevokePeerNotice {
    fn canonical_bytes(issuer_id: &AgentId, revoked_peer_id: &AgentId, revoked_at: i64) -> Vec<u8> {
        format!("{issuer_id}|{revoked_peer_id}|{revoked_at}").into_bytes()
    }

    pub fn create(issuer: &HybridIdentity, revoked_peer_id: AgentId) -> Self {
        let issuer_id = issuer.agent_id();
        let revoked_at = Utc::now().timestamp();
        let msg = Self::canonical_bytes(&issuer_id, &revoked_peer_id, revoked_at);
        let signature = issuer.sign(REVOKE_SIG_DOMAIN, &msg);
        Self {
            issuer_id,
            revoked_peer_id,
            revoked_at,
            signature,
        }
    }

    pub fn verify(&self, issuer_keys: &HybridPublicBundle) -> Result<()> {
        if issuer_keys.derive_agent_id() != self.issuer_id {
            return Err(CryptoError::SignatureInvalid(
                "issuer keys mismatch on revoke notice".into(),
            ));
        }
        let msg = Self::canonical_bytes(&self.issuer_id, &self.revoked_peer_id, self.revoked_at);
        issuer_keys.verify(REVOKE_SIG_DOMAIN, &msg, &self.signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_issue_verify_renewal_and_expiry() {
        let issuer = HybridIdentity::generate();
        let subject = HybridIdentity::generate();
        let ticket = AdmissionTicket::issue(&issuer, subject.agent_id(), DEFAULT_TICKET_TTL_SECS);

        assert!(
            ticket
                .verify(issuer.public_bundle(), ticket.issued_at)
                .is_ok()
        );
        assert!(!ticket.needs_renewal(ticket.issued_at + 100));
        assert!(ticket.needs_renewal(ticket.issued_at + 240));

        let err = ticket
            .verify(issuer.public_bundle(), ticket.expires_at + 1)
            .expect_err("must expire");
        assert!(matches!(err, CryptoError::TicketExpired));
    }

    #[test]
    fn revoke_notice_verify() {
        let issuer = HybridIdentity::generate();
        let peer = HybridIdentity::generate();
        let notice = RevokePeerNotice::create(&issuer, peer.agent_id());
        assert!(notice.verify(issuer.public_bundle()).is_ok());
        assert!(notice.verify(peer.public_bundle()).is_err());
    }
}
