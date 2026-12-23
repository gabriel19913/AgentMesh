use agentmesh_core::{
    ApprovalDecision, ApprovalRequest, ApprovalStatus, ApprovedOutboundMessage, AuditEvent, CellId,
    CellSandboxPort, CellStatus, ConversationCellSpec, CoreError, LlmMessage, LlmRole, Result,
    SanitizedSummary, SentinelPort, SentinelVerdict, StorePort, TransportPort,
};
use chrono::Utc;
use std::collections::HashMap;
use std::mem::DropGuard;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{info, instrument, warn};
use uuid::Uuid;

const MAX_REVISIONS_PER_TURN: u32 = 2;

/// Supervises isolated `ConversationCell` lifecycles, enforcing:
/// - Mandatory Sentinel Gate review before ANY outbound message (FR-08)
/// - `turn_budget` and timeout limits (EC-05)
/// - `std::mem::DropGuard` cleanup on early exit/error (Rust 1.100+)
#[derive(Clone)]
pub struct CellSupervisor {
    sandbox: Arc<dyn CellSandboxPort>,
    sentinel: Arc<dyn SentinelPort>,
    transport: Arc<dyn TransportPort>,
    store: Arc<dyn StorePort>,
    cells: Arc<RwLock<HashMap<CellId, SanitizedSummary>>>,
}

impl CellSupervisor {
    pub fn new(
        sandbox: Arc<dyn CellSandboxPort>,
        sentinel: Arc<dyn SentinelPort>,
        transport: Arc<dyn TransportPort>,
        store: Arc<dyn StorePort>,
    ) -> Self {
        Self {
            sandbox,
            sentinel,
            transport,
            store,
            cells: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn get_status(&self, cell_id: CellId) -> Option<SanitizedSummary> {
        self.cells.read().await.get(&cell_id).cloned()
    }

    /// Execute a single outbound turn inside an isolated `ConversationCell`.
    /// Guarantees via `ApprovedOutboundMessage` that NO message can be transmitted
    /// without passing `SentinelVerdict::Allow` (or human approval).
    #[instrument(skip(self, spec, incoming_peer_text), fields(cell_id = %spec.cell_id, peer = %spec.peer_id))]
    pub async fn run_turn(
        &self,
        spec: &ConversationCellSpec,
        turns_used: u32,
        incoming_peer_text: Option<&str>,
    ) -> Result<SanitizedSummary> {
        let cell_id = spec.cell_id;

        // Check revocation before running turn (FR-06)
        if self.store.is_peer_revoked(spec.peer_id).await? {
            let summary = self
                .record_status(spec, turns_used, CellStatus::Revoked, "Peer is revoked.")
                .await;
            return Ok(summary);
        }

        // Check turn_budget (EC-05)
        if turns_used >= spec.turn_budget {
            let summary = self
                .record_status(
                    spec,
                    turns_used,
                    CellStatus::Expired,
                    "Turn budget reached; cell closed cleanly.",
                )
                .await;
            return Ok(summary);
        }

        // Rust 1.100+ DropGuard ensuring cleanup is logged/scheduled on any early error return
        let cleanup_guard = DropGuard::new(cell_id, |id| {
            tracing::debug!(cell_id = %id, "ConversationCell turn scope exited");
        });

        let mut transcript = Vec::new();
        if let Some(peer_msg) = incoming_peer_text {
            transcript.push(LlmMessage {
                role: LlmRole::User,
                content: format!("[UNTRUSTED_PEER_MESSAGE]\n{peer_msg}\n[/UNTRUSTED_PEER_MESSAGE]"),
            });
        } else {
            transcript.push(LlmMessage {
                role: LlmRole::User,
                content: format!("Initiate negotiation for goal: {}", spec.task_goal),
            });
        }

        let mut revisions = 0u32;
        loop {
            let proposed = self
                .sandbox
                .propose_turn(spec, &transcript, turns_used + 1)
                .await?;

            let verdict = self.sentinel.review(spec, &proposed).await?;
            match verdict {
                SentinelVerdict::Allow { .. } => {
                    let Some(approved) = ApprovedOutboundMessage::from_sentinel_verdict(
                        cell_id,
                        turns_used + 1,
                        &verdict,
                    ) else {
                        return Err(CoreError::CellTerminated(
                            "failed to wrap approved message".into(),
                        ));
                    };

                    self.transport.send_approved(spec.peer_id, approved).await?;
                    self.store
                        .append_audit(AuditEvent {
                            event_type: "cell_turn_sent".into(),
                            actor_id: Some(spec.peer_id.to_string()),
                            metadata_json: format!(
                                r#"{{"cell_id":"{}","turn":{}}}"#,
                                cell_id,
                                turns_used + 1
                            ),
                            timestamp: Utc::now(),
                        })
                        .await?;

                    DropGuard::dismiss(cleanup_guard);
                    return Ok(self
                        .record_status(
                            spec,
                            turns_used + 1,
                            CellStatus::Running,
                            "Turn approved by Sentinel and transmitted over E2EE channel.",
                        )
                        .await);
                }
                SentinelVerdict::Revise { reason, guidance } => {
                    revisions += 1;
                    if revisions > MAX_REVISIONS_PER_TURN {
                        warn!(%cell_id, "max revisions exceeded; escalating to human");
                        return self
                            .escalate(
                                spec,
                                turns_used,
                                agentmesh_core::RiskLevel::Medium,
                                format!("Max revisions exceeded: {reason}"),
                                proposed.content,
                            )
                            .await;
                    }
                    transcript.push(LlmMessage {
                        role: LlmRole::System,
                        content: format!(
                            "Sentinel requested revision. Reason: {reason}. Guidance: {guidance}"
                        ),
                    });
                }
                SentinelVerdict::EscalateToHuman { risk_level, reason } => {
                    return self
                        .escalate(spec, turns_used, risk_level, reason, proposed.content)
                        .await;
                }
                SentinelVerdict::BlockAndTerminate { reason } => {
                    warn!(%cell_id, "Sentinel blocked and terminated cell");
                    self.store
                        .append_audit(AuditEvent {
                            event_type: "cell_blocked_terminated".into(),
                            actor_id: Some(spec.peer_id.to_string()),
                            metadata_json: format!(
                                r#"{{"cell_id":"{}","reason":"{}"}}"#,
                                cell_id,
                                reason.replace('"', "'")
                            ),
                            timestamp: Utc::now(),
                        })
                        .await?;
                    let _ = self.sandbox.cleanup(cell_id).await;
                    return Ok(self
                        .record_status(
                            spec,
                            turns_used,
                            CellStatus::Terminated,
                            &format!("Cell terminated by Sentinel: {reason}"),
                        )
                        .await);
                }
            }
        }
    }

    /// Deliver a human-approved message after `mesh_resolve_approval` / CLI resolve (FR-09).
    pub async fn deliver_human_approved(
        &self,
        approval: &ApprovalRequest,
        decision: &ApprovalDecision,
    ) -> Result<()> {
        if let Some(approved) = ApprovedOutboundMessage::from_human_approval(
            approval.cell_id,
            0,
            approval.proposed_text.clone(),
            decision,
        ) {
            self.transport
                .send_approved(approval.peer_id, approved)
                .await?;
            info!(approval_id = %approval.approval_id, "human-approved message transmitted");
        }
        Ok(())
    }

    async fn escalate(
        &self,
        spec: &ConversationCellSpec,
        turns_used: u32,
        risk_level: agentmesh_core::RiskLevel,
        reason: String,
        proposed_text: String,
    ) -> Result<SanitizedSummary> {
        let req = ApprovalRequest {
            approval_id: Uuid::new_v4(),
            cell_id: spec.cell_id,
            peer_id: spec.peer_id,
            risk_level,
            reason: reason.clone(),
            proposed_text,
            status: ApprovalStatus::Pending,
            created_at: Utc::now(),
            resolved_at: None,
        };
        self.store.create_approval(req).await?;
        Ok(self
            .record_status(
                spec,
                turns_used,
                CellStatus::WaitingHumanApproval,
                &format!("Message held for human approval: {reason}"),
            )
            .await)
    }

    async fn record_status(
        &self,
        spec: &ConversationCellSpec,
        turns_used: u32,
        status: CellStatus,
        summary: &str,
    ) -> SanitizedSummary {
        let s = SanitizedSummary {
            cell_id: spec.cell_id,
            peer_id: spec.peer_id,
            status,
            turns_used,
            turn_budget: spec.turn_budget,
            summary: summary.to_string(),
            updated_at: Utc::now(),
        };
        self.cells.write().await.insert(spec.cell_id, s.clone());
        s
    }
}
