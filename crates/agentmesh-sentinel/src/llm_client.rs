use agentmesh_core::{CoreError, LlmClient, LlmProfileConfig, LlmRequest, LlmRole, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Universal OpenAI-compatible HTTP client (`/v1/chat/completions`),
/// supporting Ollama, LM Studio, vLLM, OpenAI, OpenRouter, and Gemini OpenAI-compat endpoints.
#[derive(Clone)]
pub struct OpenAiCompatLlmClient {
    http: reqwest::Client,
    base_url: String,
    model: String,
    api_key: Option<String>,
}

#[derive(Serialize)]
struct ChatCompletionRequest<'a> {
    model: &'a str,
    messages: Vec<ChatMessage<'a>>,
    max_tokens: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_format: Option<ResponseFormat<'a>>,
}

#[derive(Serialize)]
struct ChatMessage<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Serialize)]
struct ResponseFormat<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
}

#[derive(Deserialize)]
struct ChatCompletionResponse {
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    message: ChoiceMessage,
}

#[derive(Deserialize)]
struct ChoiceMessage {
    content: Option<String>,
}

impl OpenAiCompatLlmClient {
    pub fn from_config(cfg: &LlmProfileConfig) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(cfg.timeout_secs))
            .build()
            .map_err(|e| CoreError::ConfigError(format!("http client build: {e}")))?;

        let api_key = cfg
            .api_key_env
            .as_ref()
            .and_then(|env_name| std::env::var(env_name).ok());

        Ok(Self {
            http,
            base_url: cfg.base_url.trim_end_matches('/').to_string(),
            model: cfg.model.clone(),
            api_key,
        })
    }
}

#[async_trait]
impl LlmClient for OpenAiCompatLlmClient {
    async fn complete(&self, request: LlmRequest) -> Result<String> {
        let url = format!("{}/chat/completions", self.base_url);
        let messages = request
            .messages
            .iter()
            .map(|m| ChatMessage {
                role: match m.role {
                    LlmRole::System => "system",
                    LlmRole::User => "user",
                    LlmRole::Assistant => "assistant",
                },
                content: &m.content,
            })
            .collect();

        let body = ChatCompletionRequest {
            model: &self.model,
            messages,
            max_tokens: request.max_tokens,
            response_format: if request.json_mode {
                Some(ResponseFormat {
                    kind: "json_object",
                })
            } else {
                None
            },
        };

        let mut req = self.http.post(&url).json(&body);
        if let Some(key) = &self.api_key {
            req = req.bearer_auth(key);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| CoreError::LlmError(format!("request failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(CoreError::LlmError(format!(
                "non-2xx status from LLM endpoint: {}",
                resp.status()
            )));
        }

        let parsed: ChatCompletionResponse = resp
            .json()
            .await
            .map_err(|e| CoreError::LlmError(format!("invalid LLM JSON envelope: {e}")))?;

        parsed
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .ok_or_else(|| CoreError::LlmError("empty completion choices".into()))
    }
}
