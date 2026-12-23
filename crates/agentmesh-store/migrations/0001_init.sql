CREATE TABLE IF NOT EXISTS peers (
    agent_id TEXT PRIMARY KEY,
    display_name TEXT,
    trust_tier TEXT NOT NULL,
    public_bundle_enc BLOB NOT NULL,
    relay_url TEXT,
    direct_addr TEXT,
    status TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
);

CREATE TABLE IF NOT EXISTS invites (
    nonce_hex TEXT PRIMARY KEY,
    direction TEXT NOT NULL,
    trust_tier TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER,
    used_by TEXT
);

CREATE TABLE IF NOT EXISTS revocations (
    agent_id TEXT PRIMARY KEY,
    revoked_at INTEGER NOT NULL,
    reason TEXT
);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    cell_id TEXT NOT NULL,
    peer_id TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    reason TEXT NOT NULL,
    proposed_payload_enc BLOB NOT NULL,
    status TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    resolved_at INTEGER
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    actor_id TEXT,
    metadata_json TEXT NOT NULL,
    prev_hash BLOB NOT NULL,
    entry_hash BLOB NOT NULL
);
