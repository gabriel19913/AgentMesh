use crate::types::TrustTier;
use serde::{Deserialize, Serialize};

/// Controls how inbound negotiation requests from a peer are handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundMode {
    AutoAcceptWithSnapshot,
    RequireHumanApproval,
}

/// Egress and inbound governance policy applied to a ConversationCell.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressPolicy {
    pub policy_id: String,
    pub max_message_bytes: usize,
    pub allowed_topics: Vec<String>,
    pub blocked_patterns: Vec<String>,
    pub require_human_approval_on_ambiguous: bool,
    pub inbound_mode: InboundMode,
}

impl EgressPolicy {
    pub fn default_for_tier(tier: TrustTier) -> Self {
        match tier {
            TrustTier::TrustedPartner => Self {
                policy_id: "trusted_partner_default".into(),
                max_message_bytes: 16 * 1024,
                allowed_topics: vec![
                    "scheduling".into(),
                    "collaboration".into(),
                    "general".into(),
                ],
                blocked_patterns: vec![],
                require_human_approval_on_ambiguous: true,
                inbound_mode: InboundMode::AutoAcceptWithSnapshot,
            },
            TrustTier::Friend => Self {
                policy_id: "friend_default".into(),
                max_message_bytes: 8 * 1024,
                allowed_topics: vec!["scheduling".into(), "social".into()],
                blocked_patterns: vec![],
                require_human_approval_on_ambiguous: true,
                inbound_mode: InboundMode::AutoAcceptWithSnapshot,
            },
            TrustTier::Colleague => Self {
                policy_id: "colleague_default".into(),
                max_message_bytes: 8 * 1024,
                allowed_topics: vec!["scheduling".into(), "work".into()],
                blocked_patterns: vec![],
                require_human_approval_on_ambiguous: true,
                inbound_mode: InboundMode::RequireHumanApproval,
            },
            TrustTier::External => Self {
                policy_id: "external_default".into(),
                max_message_bytes: 4 * 1024,
                allowed_topics: vec!["scheduling".into()],
                blocked_patterns: vec![],
                require_human_approval_on_ambiguous: true,
                inbound_mode: InboundMode::RequireHumanApproval,
            },
        }
    }
}
