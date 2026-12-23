use agentmesh_core::{CoreError, Result};
use std::time::Duration;
use tokio_tungstenite::connect_async;
use tracing::warn;

/// Exponential backoff with deterministic jitter for Blind Relay reconnection (EC-06).
pub async fn connect_ws_with_backoff(
    url: &str,
    max_attempts: u32,
) -> Result<
    tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
> {
    let mut delay_ms = 200u64;
    for attempt in 1..=max_attempts {
        match connect_async(url).await {
            Ok((stream, _)) => return Ok(stream),
            Err(e) => {
                warn!(attempt, delay_ms, error = %e, "relay websocket connect failed; backing off");
                if attempt == max_attempts {
                    return Err(CoreError::TransportError(format!(
                        "failed to connect to relay after {max_attempts} attempts: {e}"
                    )));
                }
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                delay_ms = (delay_ms * 2).min(10_000);
            }
        }
    }
    Err(CoreError::TransportError("unreachable".into()))
}
