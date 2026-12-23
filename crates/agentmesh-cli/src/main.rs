mod control_api;

use agentmesh_core::{
    AgentId, AgentMeshConfig, ApprovalDecision, AuditEvent, PeerRecord, PeerStatus, StorePort,
    TrustTier,
};
use agentmesh_crypto::{DEFAULT_INVITE_TTL_HOURS, HybridIdentity, InviteUri, KeyStore};
use agentmesh_store::SqliteStore;
use anyhow::{Context, bail};
use chrono::Utc;
use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use tracing::info;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Parser, Debug)]
#[command(
    name = "agentmesh",
    version,
    about = "AgentMesh — Post-Quantum E2EE Daemon & CLI for MCP AI Agents"
)]
struct Cli {
    #[arg(long, default_value = ".agentmesh", env = "AGENTMESH_DATA_DIR")]
    data_dir: PathBuf,

    #[arg(long, env = "AGENTMESH_KEYSTORE_PASSPHRASE_FILE")]
    passphrase_file: Option<PathBuf>,

    #[arg(long, default_value_t = false)]
    headless: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Generate hybrid post-quantum identity and initialize local database/config (FR-01)
    Init {
        #[arg(long, default_value = "AgentMesh Node")]
        name: String,
        #[arg(long, default_value = "wss://relay.example.com/ws")]
        relay: String,
    },
    /// Manage single-use invites (FR-02, FR-03)
    Invite {
        #[command(subcommand)]
        action: InviteCmd,
    },
    /// Manage trusted peers and revocations (FR-03, FR-06)
    Peer {
        #[command(subcommand)]
        action: PeerCmd,
    },
    /// Manage Sentinel-escalated human approvals (FR-09)
    Approvals {
        #[command(subcommand)]
        action: ApprovalCmd,
    },
    /// Verify tamper-evident hash-chained audit log
    Audit {
        #[command(subcommand)]
        action: AuditCmd,
    },
    /// Run the AgentMesh daemon (Control API + Local Web Dashboard + Transport)
    Daemon {
        #[arg(long, default_value = "127.0.0.1:7420")]
        bind: SocketAddr,
        #[arg(long)]
        bearer_token_file: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        no_ui: bool,
        #[arg(long, default_value = "pretty")]
        log_format: String,
    },
}

#[derive(Subcommand, Debug)]
enum InviteCmd {
    Create {
        #[arg(long)]
        tier: String,
        #[arg(long, default_value_t = DEFAULT_INVITE_TTL_HOURS)]
        ttl_hours: u64,
        #[arg(long)]
        direct: Option<String>,
    },
    Accept {
        uri: String,
        #[arg(long)]
        name: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum PeerCmd {
    List,
    Revoke {
        agent_id: String,
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum ApprovalCmd {
    List,
    Resolve {
        approval_id: String,
        #[arg(long)]
        decision: String,
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum AuditCmd {
    Verify,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let ks = KeyStore::new(&cli.data_dir, cli.passphrase_file.clone(), cli.headless);

    match cli.command {
        Commands::Init { name, relay } => {
            std::fs::create_dir_all(&cli.data_dir)?;
            let id = HybridIdentity::generate();
            ks.save_identity(&id)?;

            let cfg = AgentMeshConfig::default_with_data_dir(name, cli.data_dir.clone(), relay);
            let cfg_toml = toml::to_string_pretty(&cfg)?;
            std::fs::write(cli.data_dir.join("config.toml"), cfg_toml)?;

            let store_key = ks.derive_store_key()?;
            let store =
                SqliteStore::connect_file(&cli.data_dir.join("agentmesh.db"), *store_key).await?;
            store
                .append_audit(AuditEvent {
                    event_type: "node_initialized".into(),
                    actor_id: Some(id.agent_id().to_string()),
                    metadata_json: "{}".into(),
                    timestamp: Utc::now(),
                })
                .await?;

            println!("Initialized AgentMesh node.");
            println!("AgentId: {}", id.agent_id());
            Ok(())
        }
        Commands::Invite { action } => {
            let id = ks.load_identity()?;
            let store_key = ks.derive_store_key()?;
            let store =
                SqliteStore::connect_file(&cli.data_dir.join("agentmesh.db"), *store_key).await?;
            match action {
                InviteCmd::Create {
                    tier,
                    ttl_hours,
                    direct,
                } => {
                    let trust_tier = TrustTier::from_str(&tier)?;
                    let cfg_text = std::fs::read_to_string(cli.data_dir.join("config.toml"))
                        .context("read config.toml")?;
                    let cfg: AgentMeshConfig = toml::from_str(&cfg_text)?;
                    let invite =
                        InviteUri::create(&id, trust_tier, cfg.relay.url, direct, ttl_hours);
                    store
                        .record_invite_created(&invite.nonce_hex, trust_tier, invite.expires_at)
                        .await?;
                    println!("{}", invite.to_uri_string()?);
                    Ok(())
                }
                InviteCmd::Accept { uri, name } => {
                    let now = Utc::now().timestamp();
                    let parsed = InviteUri::parse_and_verify(&uri, now)?;
                    store
                        .consume_invite_nonce(&parsed.nonce_hex, parsed.peer_id)
                        .await?;
                    let record = PeerRecord {
                        agent_id: parsed.peer_id,
                        display_name: name,
                        trust_tier: parsed.trust_tier,
                        public_bundle_json: serde_json::to_string(&parsed.public_bundle)?,
                        relay_url: Some(parsed.relay_url),
                        direct_addr: parsed.direct_addr,
                        status: PeerStatus::Active,
                        created_at: Utc::now(),
                        revoked_at: None,
                    };
                    store.upsert_peer(record).await?;
                    store
                        .append_audit(AuditEvent {
                            event_type: "invite_accepted".into(),
                            actor_id: Some(parsed.peer_id.to_string()),
                            metadata_json: format!(r#"{{"tier":"{}"}}"#, parsed.trust_tier),
                            timestamp: Utc::now(),
                        })
                        .await?;
                    println!(
                        "Paired with peer {} (tier: {})",
                        parsed.peer_id, parsed.trust_tier
                    );
                    Ok(())
                }
            }
        }
        Commands::Peer { action } => {
            let store_key = ks.derive_store_key()?;
            let store =
                SqliteStore::connect_file(&cli.data_dir.join("agentmesh.db"), *store_key).await?;
            match action {
                PeerCmd::List => {
                    let peers = store.list_peers().await?;
                    println!("{}", serde_json::to_string_pretty(&peers)?);
                    Ok(())
                }
                PeerCmd::Revoke { agent_id, reason } => {
                    let id = AgentId::from_str(&agent_id)?;
                    store.revoke_peer(id, reason.clone()).await?;
                    store
                        .append_audit(AuditEvent {
                            event_type: "peer_revoked".into(),
                            actor_id: Some(id.to_string()),
                            metadata_json: "{}".into(),
                            timestamp: Utc::now(),
                        })
                        .await?;
                    println!("Revoked peer {id}");
                    Ok(())
                }
            }
        }
        Commands::Approvals { action } => {
            let store_key = ks.derive_store_key()?;
            let store =
                SqliteStore::connect_file(&cli.data_dir.join("agentmesh.db"), *store_key).await?;
            match action {
                ApprovalCmd::List => {
                    let pending = store.list_pending_approvals().await?;
                    println!("{}", serde_json::to_string_pretty(&pending)?);
                    Ok(())
                }
                ApprovalCmd::Resolve {
                    approval_id,
                    decision,
                    reason,
                } => {
                    let uuid = Uuid::from_str(&approval_id)?;
                    let dec = match decision.as_str() {
                        "approve" => ApprovalDecision::Approve,
                        "reject" => ApprovalDecision::Reject { reason },
                        other => bail!("invalid decision '{other}'; use approve or reject"),
                    };
                    let resolved = store.resolve_approval(uuid, dec).await?;
                    println!(
                        "Resolved approval {} -> {:?}",
                        resolved.approval_id, resolved.status
                    );
                    Ok(())
                }
            }
        }
        Commands::Audit { action } => {
            let store_key = ks.derive_store_key()?;
            let store =
                SqliteStore::connect_file(&cli.data_dir.join("agentmesh.db"), *store_key).await?;
            match action {
                AuditCmd::Verify => {
                    let count = store.verify_audit_chain().await?;
                    println!("Audit hash chain verified ({count} entries).");
                    Ok(())
                }
            }
        }
        Commands::Daemon {
            bind,
            bearer_token_file,
            no_ui,
            log_format,
        } => {
            if log_format == "json" {
                tracing_subscriber::fmt().json().init();
            } else {
                tracing_subscriber::fmt().init();
            }

            // Fail-closed VPS binding guard: non-loopback requires bearer token file
            if !bind.ip().is_loopback() && bearer_token_file.is_none() {
                bail!(
                    "refusing to bind non-loopback address {bind} without --bearer-token-file (fail-closed)"
                );
            }

            let bearer_token = match bearer_token_file {
                Some(path) => {
                    let raw = std::fs::read_to_string(&path).with_context(|| {
                        format!("failed reading bearer token file: {}", path.display())
                    })?;
                    Some(Arc::new(Zeroizing::new(raw.trim().to_string())))
                }
                None => None,
            };

            let id = Arc::new(ks.load_identity()?);
            let store_key = ks.derive_store_key()?;
            let store =
                SqliteStore::connect_file(&cli.data_dir.join("agentmesh.db"), *store_key).await?;
            let cfg_text = std::fs::read_to_string(cli.data_dir.join("config.toml"))
                .context("read config.toml")?;
            let cfg: AgentMeshConfig = toml::from_str(&cfg_text)?;

            let state = control_api::DaemonState {
                identity: id.clone(),
                store,
                config: Arc::new(cfg),
                bearer_token,
            };
            let app = control_api::build_router(state, !no_ui);

            let listener = tokio::net::TcpListener::bind(bind)
                .await
                .with_context(|| format!("failed to bind {bind}"))?;
            info!(
                %bind,
                agent_id = %id.agent_id(),
                ui = !no_ui,
                "agentmesh daemon listening"
            );

            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                    info!("agentmesh daemon shutting down gracefully");
                })
                .await?;
            Ok(())
        }
    }
}
