use crate::policy::EgressPolicy;
use crate::types::TrustTier;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentMeshConfig {
    pub node: NodeConfig,
    pub relay: RelayConfig,
    pub quic: QuicConfig,
    pub cell_llm: LlmProfileConfig,
    pub sentinel_llm: LlmProfileConfig,
    #[serde(default)]
    pub inbound_policies: HashMap<String, EgressPolicy>,
    #[serde(default)]
    pub notifications: NotificationConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    pub display_name: String,
    pub data_dir: PathBuf,
    pub control_bind: String,
    pub bearer_token_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayConfig {
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuicConfig {
    pub enabled: bool,
    pub bind_addr: String,
    pub public_addr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmProfileConfig {
    pub base_url: String,
    pub model: String,
    pub api_key_env: Option<String>,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NotificationConfig {
    pub approval_webhook_url: Option<String>,
}

impl AgentMeshConfig {
    pub fn default_with_data_dir(
        display_name: String,
        data_dir: PathBuf,
        relay_url: String,
    ) -> Self {
        let mut inbound_policies = HashMap::new();
        for tier in [
            TrustTier::TrustedPartner,
            TrustTier::Friend,
            TrustTier::Colleague,
            TrustTier::External,
        ] {
            inbound_policies.insert(tier.to_string(), EgressPolicy::default_for_tier(tier));
        }

        Self {
            node: NodeConfig {
                display_name,
                data_dir,
                control_bind: "127.0.0.1:7420".into(),
                bearer_token_file: None,
            },
            relay: RelayConfig { url: relay_url },
            quic: QuicConfig {
                enabled: true,
                bind_addr: "0.0.0.0:7421".into(),
                public_addr: None,
            },
            cell_llm: LlmProfileConfig {
                base_url: "http://127.0.0.1:11434/v1".into(),
                model: "llama3.2".into(),
                api_key_env: None,
                timeout_secs: 30,
            },
            sentinel_llm: LlmProfileConfig {
                base_url: "http://127.0.0.1:11434/v1".into(),
                model: "llama3.2".into(),
                api_key_env: None,
                timeout_secs: 10,
            },
            inbound_policies,
            notifications: NotificationConfig::default(),
        }
    }
}
