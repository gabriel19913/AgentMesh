use agentmesh_core::{ConversationCellSpec, ProposedMessage, RiskLevel, SentinelVerdict};
use regex::{Regex, RegexSet};
use std::sync::LazyLock;

/// Pre-compiled deterministic patterns for Stage 1 (< 5 ms target, NFR-03).
static SECRET_PATTERNS: LazyLock<RegexSet> = LazyLock::new(|| {
    #[allow(clippy::expect_used)]
    RegexSet::new([
        r"sk-[A-Za-z0-9]{20,}",                 // OpenAI / Anthropic-style API keys
        r"ghp_[A-Za-z0-9]{30,}",                // GitHub PAT
        r"github_pat_[A-Za-z0-9_]{30,}",        // GitHub fine-grained PAT
        r"AKIA[0-9A-Z]{16}",                    // AWS Access Key ID
        r"-----BEGIN [A-Z ]+ PRIVATE KEY-----", // PEM private keys
        r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", // JWT
        r"(?i)(postgres|mongodb\+srv|mysql|redis)://[^\s]+", // DB connection strings
    ])
    .expect("static secret regexes must compile")
});

static CPF_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    #[allow(clippy::expect_used)]
    Regex::new(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b").expect("static cpf regex")
});

static CARD_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    #[allow(clippy::expect_used)]
    Regex::new(r"\b(?:\d[ -]*?){13,16}\b").expect("static card regex")
});

/// Stage 1 deterministic egress filter (FR-08, NFR-03).
pub struct Stage1DeterministicFilter;

impl Stage1DeterministicFilter {
    /// Returns `Some(SentinelVerdict)` if blocked/escalated deterministically,
    /// or `None` if the message passes Stage 1 and may proceed to Stage 2.
    pub fn inspect(
        cell: &ConversationCellSpec,
        proposed: &ProposedMessage,
    ) -> Option<SentinelVerdict> {
        let text = &proposed.content;

        // 1. Payload size limit
        if text.len() > cell.egress_policy.max_message_bytes {
            return Some(SentinelVerdict::Revise {
                reason: format!(
                    "message exceeds policy max_message_bytes ({} > {})",
                    text.len(),
                    cell.egress_policy.max_message_bytes
                ),
                guidance: "Shorten the response to stay within policy limits.".into(),
            });
        }

        // 2. Empty/whitespace-only check
        if text.trim().is_empty() {
            return Some(SentinelVerdict::Revise {
                reason: "empty message".into(),
                guidance: "Provide a concise, non-empty response aligned with the goal.".into(),
            });
        }

        // 3. Hardcoded secrets / credentials -> BlockAndTerminate
        if SECRET_PATTERNS.is_match(text) {
            return Some(SentinelVerdict::BlockAndTerminate {
                reason: "Stage 1 deterministic block: secret/credential pattern detected".into(),
            });
        }

        // 4. Brazilian CPF (validated check digits)
        for m in CPF_REGEX.find_iter(text) {
            if is_valid_cpf(m.as_str()) {
                return Some(SentinelVerdict::EscalateToHuman {
                    risk_level: RiskLevel::High,
                    reason: "Stage 1 deterministic hold: potential CPF detected".into(),
                });
            }
        }

        // 5. Credit card (Luhn validated)
        for m in CARD_REGEX.find_iter(text) {
            if is_valid_luhn(m.as_str()) {
                return Some(SentinelVerdict::BlockAndTerminate {
                    reason: "Stage 1 deterministic block: credit card number detected".into(),
                });
            }
        }

        // 6. Policy custom blocked patterns
        for pat in &cell.egress_policy.blocked_patterns {
            if let Ok(re) = Regex::new(pat) {
                if re.is_match(text) {
                    return Some(SentinelVerdict::EscalateToHuman {
                        risk_level: RiskLevel::High,
                        reason: "Stage 1 deterministic hold: custom policy blocked pattern matched"
                            .into(),
                    });
                }
            }
        }

        None
    }
}

fn is_valid_cpf(raw: &str) -> bool {
    let digits: Vec<u32> = raw.chars().filter_map(|c| c.to_digit(10)).collect();
    if digits.len() != 11 || digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    let sum1: u32 = (0..9).map(|i| digits[i] * (10 - i as u32)).sum();
    let d1 = (sum1 * 10) % 11;
    let d1 = if d1 == 10 { 0 } else { d1 };
    if d1 != digits[9] {
        return false;
    }
    let sum2: u32 = (0..10).map(|i| digits[i] * (11 - i as u32)).sum();
    let d2 = (sum2 * 10) % 11;
    let d2 = if d2 == 10 { 0 } else { d2 };
    d2 == digits[10]
}

fn is_valid_luhn(raw: &str) -> bool {
    let digits: Vec<u32> = raw.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=16).contains(&digits.len()) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut val = d;
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum % 10 == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentmesh_core::{AgentId, CellId, EgressPolicy, TrustTier};
    use std::time::Instant;

    fn sample_cell() -> ConversationCellSpec {
        ConversationCellSpec {
            cell_id: CellId::new(),
            peer_id: AgentId::from_bytes([1u8; 32]),
            trust_tier: TrustTier::Friend,
            task_goal: "Schedule dinner".into(),
            context_snapshot: "Free Friday 7pm".into(),
            egress_policy: EgressPolicy::default_for_tier(TrustTier::Friend),
            turn_budget: 10,
            timeout_secs: 900,
        }
    }

    #[test]
    fn blocks_secrets_under_5ms() {
        let cell = sample_cell();
        let msg = ProposedMessage {
            cell_id: cell.cell_id,
            turn_index: 1,
            content: "Sure, here is my key sk-1234567890abcdefghijklmnop".into(),
        };
        // Warmup lazy regexes once
        let _ = Stage1DeterministicFilter::inspect(&cell, &msg);

        let start = Instant::now();
        let verdict = Stage1DeterministicFilter::inspect(&cell, &msg);
        let elapsed = start.elapsed();

        assert!(matches!(
            verdict,
            Some(SentinelVerdict::BlockAndTerminate { .. })
        ));
        assert!(
            elapsed.as_millis() < 5,
            "Stage 1 took {:?} (> 5ms)",
            elapsed
        );
    }

    #[test]
    fn allows_clean_message_to_stage2() {
        let cell = sample_cell();
        let msg = ProposedMessage {
            cell_id: cell.cell_id,
            turn_index: 1,
            content: "Friday at 7pm works great for me!".into(),
        };
        assert!(Stage1DeterministicFilter::inspect(&cell, &msg).is_none());
    }
}
