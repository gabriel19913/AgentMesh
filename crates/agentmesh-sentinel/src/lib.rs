//! Two-stage fail-closed Sentinel Gate (FR-08, NFR-01, NFR-03, EC-04).

pub mod llm_client;
pub mod stage1;
pub mod stage2;

pub use llm_client::OpenAiCompatLlmClient;
pub use stage1::Stage1DeterministicFilter;
pub use stage2::TwoStageSentinel;
