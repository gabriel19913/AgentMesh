use crate::cipher::FieldCipher;
use agentmesh_core::{
    AgentId, ApprovalDecision, ApprovalRequest, ApprovalStatus, AuditEvent, CellId, CoreError,
    PeerRecord, PeerStatus, Result, RiskLevel, StorePort, TrustTier,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use std::path::Path;
use std::str::FromStr;
use uuid::Uuid;

const GENESIS_HASH: [u8; 32] = [0u8; 32];

#[derive(Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
    cipher: FieldCipher,
}

impl SqliteStore {
    pub async fn connect_file(path: &Path, key: [u8; 32]) -> Result<Self> {
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(opts)
            .await
            .map_err(|e| CoreError::StoreError(format!("sqlite connect: {e}")))?;
        let store = Self {
            pool,
            cipher: FieldCipher::new(key),
        };
        store.run_migrations().await?;
        Ok(store)
    }

    pub async fn connect_in_memory(key: [u8; 32]) -> Result<Self> {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .map_err(|e| CoreError::StoreError(format!("sqlite memory connect: {e}")))?;
        let store = Self {
            pool,
            cipher: FieldCipher::new(key),
        };
        store.run_migrations().await?;
        Ok(store)
    }

    async fn run_migrations(&self) -> Result<()> {
        let schema = include_str!("../migrations/0001_init.sql");
        for stmt in schema.split(';') {
            let trimmed = stmt.trim();
            if !trimmed.is_empty() {
                sqlx::query(trimmed)
                    .execute(&self.pool)
                    .await
                    .map_err(|e| CoreError::StoreError(format!("migration failed: {e}")))?;
            }
        }
        Ok(())
    }

    fn compute_entry_hash(
        prev_hash: &[u8],
        timestamp: i64,
        event_type: &str,
        actor_id: Option<&str>,
        metadata_json: &str,
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(prev_hash);
        hasher.update(timestamp.to_be_bytes());
        hasher.update(event_type.as_bytes());
        hasher.update(actor_id.unwrap_or("").as_bytes());
        hasher.update(metadata_json.as_bytes());
        hasher.finalize().into()
    }

    fn ts_to_dt(ts: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(ts, 0).unwrap_or_else(Utc::now)
    }
}

#[async_trait]
impl StorePort for SqliteStore {
    async fn upsert_peer(&self, peer: PeerRecord) -> Result<()> {
        let bundle_enc = self.cipher.encrypt(peer.public_bundle_json.as_bytes())?;
        let status = match peer.status {
            PeerStatus::Active => "active",
            PeerStatus::Revoked => "revoked",
        };
        sqlx::query(
            "INSERT INTO peers (agent_id, display_name, trust_tier, public_bundle_enc, relay_url, direct_addr, status, created_at, revoked_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(agent_id) DO UPDATE SET
               display_name = excluded.display_name,
               trust_tier = excluded.trust_tier,
               public_bundle_enc = excluded.public_bundle_enc,
               relay_url = excluded.relay_url,
               direct_addr = excluded.direct_addr,
               status = excluded.status,
               revoked_at = excluded.revoked_at",
        )
        .bind(peer.agent_id.to_string())
        .bind(peer.display_name)
        .bind(peer.trust_tier.to_string())
        .bind(bundle_enc)
        .bind(peer.relay_url)
        .bind(peer.direct_addr)
        .bind(status)
        .bind(peer.created_at.timestamp())
        .bind(peer.revoked_at.map(|d| d.timestamp()))
        .execute(&self.pool)
        .await
        .map_err(|e| CoreError::StoreError(format!("upsert_peer: {e}")))?;
        Ok(())
    }

    async fn get_peer(&self, agent_id: AgentId) -> Result<Option<PeerRecord>> {
        let row = sqlx::query(
            "SELECT agent_id, display_name, trust_tier, public_bundle_enc, relay_url, direct_addr, status, created_at, revoked_at
             FROM peers WHERE agent_id = ?",
        )
        .bind(agent_id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| CoreError::StoreError(format!("get_peer: {e}")))?;

        let Some(row) = row else {
            return Ok(None);
        };

        let enc: Vec<u8> = row.get("public_bundle_enc");
        let dec = self.cipher.decrypt(&enc)?;
        let public_bundle_json = String::from_utf8(dec)
            .map_err(|e| CoreError::StoreError(format!("utf8 bundle: {e}")))?;
        let tier_str: String = row.get("trust_tier");
        let status_str: String = row.get("status");
        let created_ts: i64 = row.get("created_at");
        let revoked_ts: Option<i64> = row.get("revoked_at");

        Ok(Some(PeerRecord {
            agent_id,
            display_name: row.get("display_name"),
            trust_tier: TrustTier::from_str(&tier_str)?,
            public_bundle_json,
            relay_url: row.get("relay_url"),
            direct_addr: row.get("direct_addr"),
            status: if status_str == "revoked" {
                PeerStatus::Revoked
            } else {
                PeerStatus::Active
            },
            created_at: Self::ts_to_dt(created_ts),
            revoked_at: revoked_ts.map(Self::ts_to_dt),
        }))
    }

    async fn list_peers(&self) -> Result<Vec<PeerRecord>> {
        let rows = sqlx::query("SELECT agent_id FROM peers ORDER BY created_at DESC")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| CoreError::StoreError(format!("list_peers: {e}")))?;
        let mut peers = Vec::with_capacity(rows.len());
        for row in rows {
            let id_str: String = row.get("agent_id");
            let id = AgentId::from_str(&id_str)?;
            if let Some(p) = self.get_peer(id).await? {
                peers.push(p);
            }
        }
        Ok(peers)
    }

    async fn revoke_peer(&self, agent_id: AgentId, reason: Option<String>) -> Result<()> {
        let now = Utc::now().timestamp();
        let id_str = agent_id.to_string();
        sqlx::query("UPDATE peers SET status = 'revoked', revoked_at = ? WHERE agent_id = ?")
            .bind(now)
            .bind(&id_str)
            .execute(&self.pool)
            .await
            .map_err(|e| CoreError::StoreError(format!("revoke_peer update: {e}")))?;

        sqlx::query(
            "INSERT INTO revocations (agent_id, revoked_at, reason) VALUES (?, ?, ?)
             ON CONFLICT(agent_id) DO UPDATE SET revoked_at = excluded.revoked_at, reason = excluded.reason",
        )
        .bind(&id_str)
        .bind(now)
        .bind(reason)
        .execute(&self.pool)
        .await
        .map_err(|e| CoreError::StoreError(format!("revoke_peer insert: {e}")))?;
        Ok(())
    }

    async fn is_peer_revoked(&self, agent_id: AgentId) -> Result<bool> {
        let row = sqlx::query("SELECT 1 FROM revocations WHERE agent_id = ?")
            .bind(agent_id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| CoreError::StoreError(format!("is_peer_revoked: {e}")))?;
        Ok(row.is_some())
    }

    async fn record_invite_created(
        &self,
        nonce_hex: &str,
        trust_tier: TrustTier,
        expires_at: i64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO invites (nonce_hex, direction, trust_tier, expires_at) VALUES (?, 'created', ?, ?)",
        )
        .bind(nonce_hex)
        .bind(trust_tier.to_string())
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| CoreError::StoreError(format!("record_invite_created: {e}")))?;
        Ok(())
    }

    async fn consume_invite_nonce(&self, nonce_hex: &str, used_by: AgentId) -> Result<()> {
        let now = Utc::now().timestamp();
        let existing = sqlx::query("SELECT used_at FROM invites WHERE nonce_hex = ?")
            .bind(nonce_hex)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| CoreError::StoreError(format!("consume_invite select: {e}")))?;

        if let Some(row) = existing {
            let used_at: Option<i64> = row.get("used_at");
            if used_at.is_some() {
                return Err(CoreError::InviteAlreadyUsed);
            }
            sqlx::query("UPDATE invites SET used_at = ?, used_by = ? WHERE nonce_hex = ?")
                .bind(now)
                .bind(used_by.to_string())
                .bind(nonce_hex)
                .execute(&self.pool)
                .await
                .map_err(|e| CoreError::StoreError(format!("consume_invite update: {e}")))?;
        } else {
            sqlx::query(
                "INSERT INTO invites (nonce_hex, direction, trust_tier, expires_at, used_at, used_by)
                 VALUES (?, 'accepted', 'external', ?, ?, ?)",
            )
            .bind(nonce_hex)
            .bind(now)
            .bind(now)
            .bind(used_by.to_string())
            .execute(&self.pool)
            .await
            .map_err(|e| CoreError::StoreError(format!("consume_invite insert: {e}")))?;
        }
        Ok(())
    }

    async fn create_approval(&self, req: ApprovalRequest) -> Result<()> {
        let enc = self.cipher.encrypt(req.proposed_text.as_bytes())?;
        let risk = serde_json::to_string(&req.risk_level)
            .map_err(|e| CoreError::SerializationError(e.to_string()))?;
        sqlx::query(
            "INSERT INTO approvals (approval_id, cell_id, peer_id, risk_level, reason, proposed_payload_enc, status, created_at, resolved_at)
             VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, NULL)",
        )
        .bind(req.approval_id.to_string())
        .bind(req.cell_id.to_string())
        .bind(req.peer_id.to_string())
        .bind(risk)
        .bind(req.reason)
        .bind(enc)
        .bind(req.created_at.timestamp())
        .execute(&self.pool)
        .await
        .map_err(|e| CoreError::StoreError(format!("create_approval: {e}")))?;
        Ok(())
    }

    async fn list_pending_approvals(&self) -> Result<Vec<ApprovalRequest>> {
        let rows = sqlx::query(
            "SELECT approval_id, cell_id, peer_id, risk_level, reason, proposed_payload_enc, status, created_at, resolved_at
             FROM approvals WHERE status = 'pending' ORDER BY created_at ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| CoreError::StoreError(format!("list_pending_approvals: {e}")))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let enc: Vec<u8> = row.get("proposed_payload_enc");
            let dec = self.cipher.decrypt(&enc)?;
            let proposed_text = String::from_utf8(dec)
                .map_err(|e| CoreError::StoreError(format!("utf8 approval: {e}")))?;
            let id_str: String = row.get("approval_id");
            let cell_str: String = row.get("cell_id");
            let peer_str: String = row.get("peer_id");
            let risk_str: String = row.get("risk_level");
            let created_ts: i64 = row.get("created_at");
            let resolved_ts: Option<i64> = row.get("resolved_at");

            out.push(ApprovalRequest {
                approval_id: Uuid::from_str(&id_str)
                    .map_err(|e| CoreError::StoreError(format!("uuid: {e}")))?,
                cell_id: CellId(
                    Uuid::from_str(&cell_str)
                        .map_err(|e| CoreError::StoreError(format!("cell uuid: {e}")))?,
                ),
                peer_id: AgentId::from_str(&peer_str)?,
                risk_level: serde_json::from_str::<RiskLevel>(&risk_str)
                    .map_err(|e| CoreError::SerializationError(e.to_string()))?,
                reason: row.get("reason"),
                proposed_text,
                status: ApprovalStatus::Pending,
                created_at: Self::ts_to_dt(created_ts),
                resolved_at: resolved_ts.map(Self::ts_to_dt),
            });
        }
        Ok(out)
    }

    async fn resolve_approval(
        &self,
        approval_id: Uuid,
        decision: ApprovalDecision,
    ) -> Result<ApprovalRequest> {
        let now = Utc::now().timestamp();
        let (status_str, status_enum) = match &decision {
            ApprovalDecision::Approve => ("approved", ApprovalStatus::Approved),
            ApprovalDecision::Reject { .. } => ("rejected", ApprovalStatus::Rejected),
        };

        let row = sqlx::query(
            "SELECT cell_id, peer_id, risk_level, reason, proposed_payload_enc, created_at
             FROM approvals WHERE approval_id = ?",
        )
        .bind(approval_id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| CoreError::StoreError(format!("resolve_approval select: {e}")))?;

        let Some(row) = row else {
            return Err(CoreError::ApprovalNotFound(approval_id.to_string()));
        };

        sqlx::query("UPDATE approvals SET status = ?, resolved_at = ? WHERE approval_id = ?")
            .bind(status_str)
            .bind(now)
            .bind(approval_id.to_string())
            .execute(&self.pool)
            .await
            .map_err(|e| CoreError::StoreError(format!("resolve_approval update: {e}")))?;

        let enc: Vec<u8> = row.get("proposed_payload_enc");
        let dec = self.cipher.decrypt(&enc)?;
        let proposed_text = String::from_utf8(dec)
            .map_err(|e| CoreError::StoreError(format!("utf8 approval: {e}")))?;
        let cell_str: String = row.get("cell_id");
        let peer_str: String = row.get("peer_id");
        let risk_str: String = row.get("risk_level");
        let created_ts: i64 = row.get("created_at");

        Ok(ApprovalRequest {
            approval_id,
            cell_id: CellId(
                Uuid::from_str(&cell_str)
                    .map_err(|e| CoreError::StoreError(format!("cell uuid: {e}")))?,
            ),
            peer_id: AgentId::from_str(&peer_str)?,
            risk_level: serde_json::from_str::<RiskLevel>(&risk_str)
                .map_err(|e| CoreError::SerializationError(e.to_string()))?,
            reason: row.get("reason"),
            proposed_text,
            status: status_enum,
            created_at: Self::ts_to_dt(created_ts),
            resolved_at: Some(Self::ts_to_dt(now)),
        })
    }

    async fn append_audit(&self, event: AuditEvent) -> Result<()> {
        let prev_row = sqlx::query("SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| CoreError::StoreError(format!("audit prev: {e}")))?;

        let prev_hash: Vec<u8> = match prev_row {
            Some(r) => r.get("entry_hash"),
            None => GENESIS_HASH.to_vec(),
        };

        let ts = event.timestamp.timestamp();
        let entry_hash = Self::compute_entry_hash(
            &prev_hash,
            ts,
            &event.event_type,
            event.actor_id.as_deref(),
            &event.metadata_json,
        );

        sqlx::query(
            "INSERT INTO audit_log (timestamp, event_type, actor_id, metadata_json, prev_hash, entry_hash)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(ts)
        .bind(event.event_type)
        .bind(event.actor_id)
        .bind(event.metadata_json)
        .bind(prev_hash)
        .bind(entry_hash.as_slice())
        .execute(&self.pool)
        .await
        .map_err(|e| CoreError::StoreError(format!("audit insert: {e}")))?;
        Ok(())
    }

    async fn verify_audit_chain(&self) -> Result<u64> {
        let rows = sqlx::query(
            "SELECT seq, timestamp, event_type, actor_id, metadata_json, prev_hash, entry_hash
             FROM audit_log ORDER BY seq ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| CoreError::StoreError(format!("audit verify query: {e}")))?;

        let mut expected_prev = GENESIS_HASH.to_vec();
        let mut count = 0u64;

        for row in rows {
            let seq: i64 = row.get("seq");
            let ts: i64 = row.get("timestamp");
            let event_type: String = row.get("event_type");
            let actor_id: Option<String> = row.get("actor_id");
            let metadata_json: String = row.get("metadata_json");
            let prev_hash: Vec<u8> = row.get("prev_hash");
            let entry_hash: Vec<u8> = row.get("entry_hash");

            if prev_hash != expected_prev {
                return Err(CoreError::StoreError(format!(
                    "audit chain broken at seq {seq}: prev_hash mismatch"
                )));
            }
            let recomputed = Self::compute_entry_hash(
                &prev_hash,
                ts,
                &event_type,
                actor_id.as_deref(),
                &metadata_json,
            );
            if entry_hash.as_slice() != recomputed.as_slice() {
                return Err(CoreError::StoreError(format!(
                    "audit chain tampered at seq {seq}: entry_hash mismatch"
                )));
            }
            expected_prev = entry_hash;
            count += 1;
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn peer_crud_revocation_invite_replay_and_audit_chain() {
        let store = SqliteStore::connect_in_memory([0x42; 32])
            .await
            .expect("in memory store");

        let peer_id = AgentId::from_bytes([0x11; 32]);
        let record = PeerRecord {
            agent_id: peer_id,
            display_name: Some("Bob".into()),
            trust_tier: TrustTier::Friend,
            public_bundle_json: r#"{"pk":"test"}"#.into(),
            relay_url: Some("wss://relay.local/ws".into()),
            direct_addr: None,
            status: PeerStatus::Active,
            created_at: Utc::now(),
            revoked_at: None,
        };
        store.upsert_peer(record).await.expect("upsert");
        let fetched = store.get_peer(peer_id).await.expect("get").expect("some");
        assert_eq!(fetched.display_name.as_deref(), Some("Bob"));
        assert!(!store.is_peer_revoked(peer_id).await.expect("not revoked"));

        // Revocation (FR-06)
        store
            .revoke_peer(peer_id, Some("test revoke".into()))
            .await
            .expect("revoke");
        assert!(store.is_peer_revoked(peer_id).await.expect("revoked"));

        // Invite replay protection (EC-02)
        store
            .consume_invite_nonce("00112233445566778899aabbccddeeff", peer_id)
            .await
            .expect("first use ok");
        let replay = store
            .consume_invite_nonce("00112233445566778899aabbccddeeff", peer_id)
            .await
            .expect_err("second use must fail");
        assert!(matches!(replay, CoreError::InviteAlreadyUsed));

        // Audit hash chain integrity
        store
            .append_audit(AuditEvent {
                event_type: "peer_paired".into(),
                actor_id: Some(peer_id.to_string()),
                metadata_json: r#"{"tier":"friend"}"#.into(),
                timestamp: Utc::now(),
            })
            .await
            .expect("audit 1");
        store
            .append_audit(AuditEvent {
                event_type: "peer_revoked".into(),
                actor_id: Some(peer_id.to_string()),
                metadata_json: r#"{"reason":"test"}"#.into(),
                timestamp: Utc::now(),
            })
            .await
            .expect("audit 2");

        let count = store.verify_audit_chain().await.expect("chain valid");
        assert_eq!(count, 2);
    }
}
