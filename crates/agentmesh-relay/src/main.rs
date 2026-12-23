use agentmesh_core::AgentId;
use agentmesh_relay::{RelayConfig, RelayServer, build_router};
use anyhow::Context;
use clap::Parser;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "agentmesh-relay", about = "AgentMesh Blind WebSocket Relay")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8443", env = "AGENTMESH_RELAY_BIND")]
    bind: SocketAddr,

    #[arg(long, default_value_t = 16)]
    max_connections_per_ip: usize,

    #[arg(long, default_value = "public")]
    relay_mode: String,

    #[arg(long)]
    allowlist_file: Option<PathBuf>,

    #[arg(long, default_value = "pretty")]
    log_format: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    if args.log_format == "json" {
        tracing_subscriber::fmt().json().init();
    } else {
        tracing_subscriber::fmt().init();
    }

    let private_allowlist = if args.relay_mode == "private" {
        let path = args
            .allowlist_file
            .context("--allowlist-file is required when --relay-mode=private")?;
        let content = std::fs::read_to_string(&path)
            .with_context(|| format!("failed reading allowlist: {}", path.display()))?;
        let mut set = HashSet::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                set.insert(AgentId::from_str(trimmed)?);
            }
        }
        Some(set)
    } else {
        None
    };

    let config = RelayConfig {
        max_connections_per_ip: args.max_connections_per_ip,
        private_allowlist,
        ..RelayConfig::default()
    };

    let server = RelayServer::new(config);
    let app = build_router(server);

    let listener = tokio::net::TcpListener::bind(args.bind)
        .await
        .with_context(|| format!("failed to bind {}", args.bind))?;
    info!(bind = %args.bind, mode = %args.relay_mode, "agentmesh-relay listening");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
        info!("agentmesh-relay shutting down gracefully");
    })
    .await?;

    Ok(())
}
