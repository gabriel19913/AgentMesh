use crate::error::{CryptoError, Result};
use crate::identity::{HybridIdentity, HybridPublicBundle, HybridSignature};
use agentmesh_core::{AgentId, TrustTier};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use url::Url;

const INVITE_SIG_DOMAIN: &[u8] = b"agentmesh-invite-v1";
pub const DEFAULT_INVITE_TTL_HOURS: u64 = 168; // 7 days (FR-02)

/// Parsed single-use invite URI (FR-02, FR-03).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteUri {
    pub version: u8,
    pub peer_id: AgentId,
    pub fingerprint: String,
    pub relay_url: String,
    pub direct_addr: Option<String>,
    pub nonce_hex: String,
    pub expires_at: i64,
    pub trust_tier: TrustTier,
    pub public_bundle: HybridPublicBundle,
    pub signature: HybridSignature,
}

/// Compact signed invite proof sent to the Blind Relay during initial bootstrap.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedInviteProof {
    pub peer_id: AgentId,
    pub nonce_hex: String,
    pub expires_at: i64,
    pub trust_tier: TrustTier,
    pub relay_url: String,
    pub direct_addr: Option<String>,
    pub public_bundle: HybridPublicBundle,
    pub signature: HybridSignature,
}

impl InviteUri {
    #[allow(clippy::too_many_arguments)]
    fn canonical_signing_bytes(
        version: u8,
        peer_id: &AgentId,
        fingerprint: &str,
        relay_url: &str,
        direct_addr: Option<&str>,
        nonce_hex: &str,
        expires_at: i64,
        trust_tier: TrustTier,
    ) -> Vec<u8> {
        format!(
            "v={version}&peer={peer_id}&fp={fingerprint}&relay={relay_url}&direct={}&nonce={nonce_hex}&exp={expires_at}&tier={trust_tier}",
            direct_addr.unwrap_or("")
        )
        .into_bytes()
    }

    /// Create and sign a new single-use invite with a 128-bit random nonce.
    pub fn create(
        identity: &HybridIdentity,
        trust_tier: TrustTier,
        relay_url: String,
        direct_addr: Option<String>,
        ttl_hours: u64,
    ) -> Self {
        let mut nonce = [0u8; 16]; // 128 bits
        OsRng.fill_bytes(&mut nonce);
        let nonce_hex = hex::encode(nonce);
        let expires_at = Utc::now().timestamp() + (ttl_hours as i64 * 3600);
        let public_bundle = identity.public_bundle().clone();
        let fingerprint = public_bundle.fingerprint_hex();
        let peer_id = identity.agent_id();

        let msg = Self::canonical_signing_bytes(
            1,
            &peer_id,
            &fingerprint,
            &relay_url,
            direct_addr.as_deref(),
            &nonce_hex,
            expires_at,
            trust_tier,
        );
        let signature = identity.sign(INVITE_SIG_DOMAIN, &msg);

        Self {
            version: 1,
            peer_id,
            fingerprint,
            relay_url,
            direct_addr,
            nonce_hex,
            expires_at,
            trust_tier,
            public_bundle,
            signature,
        }
    }

    /// Encode to `agentmesh://invite?v=1&...` URI.
    pub fn to_uri_string(&self) -> Result<String> {
        let mut url = Url::parse("agentmesh://invite")
            .map_err(|e| CryptoError::InvalidInvite(e.to_string()))?;
        let pk_json = serde_json::to_vec(&self.public_bundle)
            .map_err(|e| CryptoError::Serialization(e.to_string()))?;
        let pk_b64 = URL_SAFE_NO_PAD.encode(pk_json);
        let sig_b64 = self.signature.to_base64url()?;

        {
            let mut q = url.query_pairs_mut();
            q.append_pair("v", &self.version.to_string());
            q.append_pair("peer", &self.peer_id.to_string());
            q.append_pair("fp", &self.fingerprint);
            q.append_pair("relay", &self.relay_url);
            if let Some(direct) = &self.direct_addr {
                q.append_pair("direct", direct);
            }
            q.append_pair("nonce", &self.nonce_hex);
            q.append_pair("exp", &self.expires_at.to_string());
            q.append_pair("tier", &self.trust_tier.to_string());
            q.append_pair("pk", &pk_b64);
            q.append_pair("sig", &sig_b64);
        }
        Ok(url.to_string())
    }

    /// Parse and cryptographically verify an invite URI at the given Unix timestamp.
    pub fn parse_and_verify(uri: &str, now_unix: i64) -> Result<Self> {
        let url = Url::parse(uri).map_err(|e| CryptoError::InvalidInvite(e.to_string()))?;
        if url.scheme() != "agentmesh" || url.host_str() != Some("invite") {
            return Err(CryptoError::InvalidInvite(
                "expected agentmesh://invite scheme".into(),
            ));
        }

        let params: HashMap<String, String> = url.query_pairs().into_owned().collect();
        let req = |k: &str| -> Result<&String> {
            params
                .get(k)
                .ok_or_else(|| CryptoError::InvalidInvite(format!("missing parameter: {k}")))
        };

        let version: u8 = req("v")?
            .parse()
            .map_err(|_| CryptoError::InvalidInvite("invalid version".into()))?;
        if version != 1 {
            return Err(CryptoError::InvalidInvite(format!(
                "unsupported invite version: {version}"
            )));
        }

        let peer_id: AgentId = req("peer")?
            .parse()
            .map_err(|e| CryptoError::InvalidInvite(format!("invalid peer id: {e}")))?;
        let fingerprint = req("fp")?.clone();
        let relay_url = req("relay")?.clone();
        let direct_addr = params.get("direct").cloned();
        let nonce_hex = req("nonce")?.clone();
        let nonce_bytes = hex::decode(&nonce_hex)
            .map_err(|_| CryptoError::InvalidInvite("invalid nonce hex".into()))?;
        if nonce_bytes.len() != 16 {
            return Err(CryptoError::InvalidInvite(
                "nonce must be 128 bits (16 bytes)".into(),
            ));
        }

        let expires_at: i64 = req("exp")?
            .parse()
            .map_err(|_| CryptoError::InvalidInvite("invalid exp timestamp".into()))?;
        if now_unix > expires_at {
            return Err(CryptoError::InviteExpired);
        }

        let trust_tier: TrustTier = req("tier")?
            .parse()
            .map_err(|e| CryptoError::InvalidInvite(format!("invalid tier: {e}")))?;

        let pk_bytes = URL_SAFE_NO_PAD
            .decode(req("pk")?)
            .map_err(|e| CryptoError::InvalidInvite(format!("invalid pk base64: {e}")))?;
        let public_bundle: HybridPublicBundle = serde_json::from_slice(&pk_bytes)
            .map_err(|e| CryptoError::Serialization(e.to_string()))?;

        if public_bundle.derive_agent_id() != peer_id {
            return Err(CryptoError::InvalidInvite(
                "peer id does not match public keys".into(),
            ));
        }
        if public_bundle.fingerprint_hex() != fingerprint {
            return Err(CryptoError::InvalidInvite("fingerprint mismatch".into()));
        }

        let signature = HybridSignature::from_base64url(req("sig")?)?;
        let msg = Self::canonical_signing_bytes(
            version,
            &peer_id,
            &fingerprint,
            &relay_url,
            direct_addr.as_deref(),
            &nonce_hex,
            expires_at,
            trust_tier,
        );
        public_bundle.verify(INVITE_SIG_DOMAIN, &msg, &signature)?;

        Ok(Self {
            version,
            peer_id,
            fingerprint,
            relay_url,
            direct_addr,
            nonce_hex,
            expires_at,
            trust_tier,
            public_bundle,
            signature,
        })
    }

    pub fn to_bootstrap_proof(&self) -> SignedInviteProof {
        SignedInviteProof {
            peer_id: self.peer_id,
            nonce_hex: self.nonce_hex.clone(),
            expires_at: self.expires_at,
            trust_tier: self.trust_tier,
            relay_url: self.relay_url.clone(),
            direct_addr: self.direct_addr.clone(),
            public_bundle: self.public_bundle.clone(),
            signature: self.signature.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invite_create_parse_and_expiry() {
        let id = HybridIdentity::generate();
        let invite = InviteUri::create(
            &id,
            TrustTier::Friend,
            "wss://relay.example.com/ws".into(),
            Some("203.0.113.10:7421".into()),
            DEFAULT_INVITE_TTL_HOURS,
        );
        let uri = invite.to_uri_string().expect("encode uri");
        let now = Utc::now().timestamp();

        let parsed = InviteUri::parse_and_verify(&uri, now).expect("valid invite");
        assert_eq!(parsed.peer_id, id.agent_id());
        assert_eq!(parsed.trust_tier, TrustTier::Friend);
        assert_eq!(parsed.direct_addr.as_deref(), Some("203.0.113.10:7421"));

        // Expired invite must fail
        let err =
            InviteUri::parse_and_verify(&uri, invite.expires_at + 10).expect_err("must be expired");
        assert!(matches!(err, CryptoError::InviteExpired));
    }
}
