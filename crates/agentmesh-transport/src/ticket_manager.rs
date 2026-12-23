use agentmesh_core::AgentId;
use agentmesh_crypto::{AdmissionTicket, DEFAULT_TICKET_TTL_SECS, HybridIdentity};
use chrono::Utc;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketStatus {
    Valid,
    NeedsRenewal,
    PausedGraceWindow,
    ExpiredOrRevoked,
}

struct PeerTicketEntry {
    ticket: AdmissionTicket,
    cancel: CancellationToken,
    paused_since: Option<i64>,
}

/// Manages 5-minute `AdmissionTicket` lifecycle, 4-minute renewal, 30s grace window (EC-01),
/// and immediate socket cancellation on revocation (FR-06).
#[derive(Clone, Default)]
pub struct TicketManager {
    entries: Arc<RwLock<HashMap<AgentId, PeerTicketEntry>>>,
}

impl TicketManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Issue a fresh 5-minute ticket for an authorized peer and return a cancellation token.
    pub async fn register_peer_ticket(
        &self,
        local_identity: &HybridIdentity,
        peer_id: AgentId,
    ) -> (AdmissionTicket, CancellationToken) {
        let ticket = AdmissionTicket::issue(local_identity, peer_id, DEFAULT_TICKET_TTL_SECS);
        let cancel = CancellationToken::new();
        self.entries.write().await.insert(
            peer_id,
            PeerTicketEntry {
                ticket: ticket.clone(),
                cancel: cancel.clone(),
                paused_since: None,
            },
        );
        (ticket, cancel)
    }

    /// Check ticket status at `now_unix` (supports EC-01 30s network grace window).
    pub async fn check_status(&self, peer_id: AgentId, now_unix: i64) -> TicketStatus {
        let mut map = self.entries.write().await;
        let Some(entry) = map.get_mut(&peer_id) else {
            return TicketStatus::ExpiredOrRevoked;
        };
        if entry.cancel.is_cancelled() {
            return TicketStatus::ExpiredOrRevoked;
        }
        if now_unix <= entry.ticket.expires_at {
            entry.paused_since = None;
            if entry.ticket.needs_renewal(now_unix) {
                return TicketStatus::NeedsRenewal;
            }
            return TicketStatus::Valid;
        }
        // Grace window up to 30 seconds for transient network hiccups (EC-01)
        let paused_at = *entry.paused_since.get_or_insert(now_unix);
        if now_unix - paused_at <= 30 {
            TicketStatus::PausedGraceWindow
        } else {
            entry.cancel.cancel();
            TicketStatus::ExpiredOrRevoked
        }
    }

    /// Renew an active peer's ticket if not revoked.
    pub async fn renew_ticket(
        &self,
        local_identity: &HybridIdentity,
        peer_id: AgentId,
    ) -> Option<AdmissionTicket> {
        let mut map = self.entries.write().await;
        let entry = map.get_mut(&peer_id)?;
        if entry.cancel.is_cancelled() {
            return None;
        }
        let fresh = AdmissionTicket::issue(local_identity, peer_id, DEFAULT_TICKET_TTL_SECS);
        entry.ticket = fresh.clone();
        entry.paused_since = None;
        Some(fresh)
    }

    /// Immediately revoke a peer: cancel active socket token and remove entry (FR-06).
    pub async fn revoke_immediately(&self, peer_id: AgentId) {
        if let Some(entry) = self.entries.write().await.remove(&peer_id) {
            entry.cancel.cancel();
        }
    }

    pub async fn current_ticket(&self, peer_id: AgentId) -> Option<AdmissionTicket> {
        let now = Utc::now().timestamp();
        let map = self.entries.read().await;
        let entry = map.get(&peer_id)?;
        if entry.cancel.is_cancelled() || now > entry.ticket.expires_at {
            None
        } else {
            Some(entry.ticket.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ticket_renewal_grace_window_and_immediate_revocation() {
        let issuer = HybridIdentity::generate();
        let peer = HybridIdentity::generate();
        let mgr = TicketManager::new();

        let (ticket, token) = mgr.register_peer_ticket(&issuer, peer.agent_id()).await;
        assert_eq!(
            mgr.check_status(peer.agent_id(), ticket.issued_at + 100)
                .await,
            TicketStatus::Valid
        );
        assert_eq!(
            mgr.check_status(peer.agent_id(), ticket.issued_at + 245)
                .await,
            TicketStatus::NeedsRenewal
        );
        // EC-01: within 30s after expiry -> PausedGraceWindow
        assert_eq!(
            mgr.check_status(peer.agent_id(), ticket.expires_at + 10)
                .await,
            TicketStatus::PausedGraceWindow
        );

        // FR-06: immediate revocation cancels token
        assert!(!token.is_cancelled());
        mgr.revoke_immediately(peer.agent_id()).await;
        assert!(token.is_cancelled());
        assert_eq!(
            mgr.check_status(peer.agent_id(), ticket.issued_at + 10)
                .await,
            TicketStatus::ExpiredOrRevoked
        );
    }
}
