use crate::error::{CryptoError, Result};
use agentmesh_core::AgentId;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{
    Signature as Ed25519Sig, Signer as _, SigningKey, Verifier as _, VerifyingKey,
};
use ml_dsa::{
    KeyExport as _, KeyInit as _, Keypair as _, MlDsa65, Signer as _,
    SigningKey as MlDsaSigningKey, Verifier as _, VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::{Kem, MlKem768};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

const AGENT_ID_DOMAIN: &[u8] = b"agentmesh-id-v1";

/// Public key bundle shared during invites and handshakes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPublicBundle {
    pub ed25519_pk: Vec<u8>,
    pub ml_dsa_65_pk: Vec<u8>,
    pub x25519_pk: Vec<u8>,
    pub ml_kem_768_pk: Vec<u8>,
}

impl HybridPublicBundle {
    /// Derive the canonical `AgentId` via SHA-256 of the hybrid signing public keys (FR-01).
    pub fn derive_agent_id(&self) -> AgentId {
        let mut hasher = Sha256::new();
        hasher.update(AGENT_ID_DOMAIN);
        hasher.update(&self.ed25519_pk);
        hasher.update(&self.ml_dsa_65_pk);
        let digest: [u8; 32] = hasher.finalize().into();
        AgentId::from_bytes(digest)
    }

    /// Fingerprint of all public keys (used in invite URI `fp=` parameter).
    pub fn fingerprint_hex(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(&self.ed25519_pk);
        hasher.update(&self.ml_dsa_65_pk);
        hasher.update(&self.x25519_pk);
        hasher.update(&self.ml_kem_768_pk);
        hex::encode(hasher.finalize())
    }

    /// Verify a hybrid signature (strict AND: both Ed25519 and ML-DSA-65 must succeed).
    pub fn verify(&self, domain: &[u8], message: &[u8], sig: &HybridSignature) -> Result<()> {
        let mut payload = Vec::with_capacity(domain.len() + message.len());
        payload.extend_from_slice(domain);
        payload.extend_from_slice(message);

        // 1. Verify Ed25519
        let ed_pk_bytes: [u8; 32] = self
            .ed25519_pk
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKey("invalid ed25519 public key length".into()))?;
        let ed_vk = VerifyingKey::from_bytes(&ed_pk_bytes)
            .map_err(|e| CryptoError::InvalidKey(format!("ed25519 pk: {e}")))?;
        let ed_sig_bytes: [u8; 64] = sig
            .ed25519_sig
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::SignatureInvalid("invalid ed25519 sig length".into()))?;
        let ed_sig = Ed25519Sig::from_bytes(&ed_sig_bytes);
        ed_vk
            .verify(&payload, &ed_sig)
            .map_err(|e| CryptoError::SignatureInvalid(format!("ed25519 verify: {e}")))?;

        // 2. Verify ML-DSA-65
        let ml_vk = MlDsaVerifyingKey::<MlDsa65>::new_from_slice(&self.ml_dsa_65_pk)
            .map_err(|_| CryptoError::InvalidKey("invalid ml-dsa-65 public key length".into()))?;
        let ml_sig = ml_dsa::Signature::<MlDsa65>::try_from(sig.ml_dsa_65_sig.as_slice())
            .map_err(|_| CryptoError::SignatureInvalid("invalid ml-dsa-65 sig length".into()))?;
        ml_vk
            .verify(&payload, &ml_sig)
            .map_err(|_| CryptoError::SignatureInvalid("ml-dsa-65 verification failed".into()))?;

        Ok(())
    }
}

/// Dual signature combining classical Ed25519 and post-quantum ML-DSA-65.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSignature {
    pub ed25519_sig: Vec<u8>,
    pub ml_dsa_65_sig: Vec<u8>,
}

impl HybridSignature {
    pub fn to_base64url(&self) -> Result<String> {
        let bytes =
            serde_json::to_vec(self).map_err(|e| CryptoError::Serialization(e.to_string()))?;
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn from_base64url(encoded: &str) -> Result<Self> {
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| CryptoError::SignatureInvalid(format!("base64 decode: {e}")))?;
        serde_json::from_slice(&bytes).map_err(|e| CryptoError::Serialization(e.to_string()))
    }
}

/// Serializable secret key bundle (always encrypted at rest and zeroized in memory).
#[derive(Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub(crate) struct SecretIdentityBlob {
    pub ed25519_seed: [u8; 32],
    pub ml_dsa_65_seed: [u8; 32],
    pub x25519_secret: [u8; 32],
    pub ml_kem_768_dk: Vec<u8>,
    pub ml_kem_768_ek: Vec<u8>,
}

/// Full hybrid post-quantum node identity (FR-01).
pub struct HybridIdentity {
    ed25519_seed: Zeroizing<[u8; 32]>,
    ml_dsa_65_seed: Zeroizing<[u8; 32]>,
    x25519_secret: Zeroizing<[u8; 32]>,
    ml_kem_768_dk: Zeroizing<Vec<u8>>,
    public_bundle: HybridPublicBundle,
    agent_id: AgentId,
}

impl fmt::Debug for HybridIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridIdentity")
            .field("agent_id", &self.agent_id)
            .field("secret_keys", &"<redacted>")
            .finish()
    }
}

impl HybridIdentity {
    /// Generate a brand-new hybrid PQ identity using `OsRng`.
    pub fn generate() -> Self {
        let mut rng = OsRng;

        let ed_sk = SigningKey::generate(&mut rng);
        let ed_seed = ed_sk.to_bytes();
        let ed_pk = ed_sk.verifying_key().to_bytes().to_vec();

        let mut ml_dsa_seed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rng, &mut ml_dsa_seed);
        let ml_dsa_sk = MlDsaSigningKey::<MlDsa65>::new(&ml_dsa_seed.into());
        let ml_dsa_pk = ml_dsa_sk.verifying_key().to_bytes().to_vec();

        let x25519_sk = X25519StaticSecret::random_from_rng(&mut rng);
        let x25519_pk = X25519PublicKey::from(&x25519_sk).as_bytes().to_vec();
        let x25519_bytes = x25519_sk.to_bytes();

        let (ml_kem_dk, ml_kem_ek) = MlKem768::generate_keypair();
        let ml_kem_dk_bytes = ml_kem_dk.to_bytes().to_vec();
        let ml_kem_ek_bytes = ml_kem_ek.to_bytes().to_vec();

        let public_bundle = HybridPublicBundle {
            ed25519_pk: ed_pk,
            ml_dsa_65_pk: ml_dsa_pk,
            x25519_pk,
            ml_kem_768_pk: ml_kem_ek_bytes,
        };
        let agent_id = public_bundle.derive_agent_id();

        Self {
            ed25519_seed: Zeroizing::new(ed_seed),
            ml_dsa_65_seed: Zeroizing::new(ml_dsa_seed),
            x25519_secret: Zeroizing::new(x25519_bytes),
            ml_kem_768_dk: Zeroizing::new(ml_kem_dk_bytes),
            public_bundle,
            agent_id,
        }
    }

    pub const fn agent_id(&self) -> AgentId {
        self.agent_id
    }

    pub const fn public_bundle(&self) -> &HybridPublicBundle {
        &self.public_bundle
    }

    pub fn x25519_secret_bytes(&self) -> &[u8; 32] {
        &self.x25519_secret
    }

    /// Sign a domain-separated message with both Ed25519 and ML-DSA-65.
    pub fn sign(&self, domain: &[u8], message: &[u8]) -> HybridSignature {
        let mut payload = Vec::with_capacity(domain.len() + message.len());
        payload.extend_from_slice(domain);
        payload.extend_from_slice(message);

        let ed_sk = SigningKey::from_bytes(&self.ed25519_seed);
        let ed_sig = ed_sk.sign(&payload).to_bytes().to_vec();

        let ml_dsa_sk = MlDsaSigningKey::<MlDsa65>::new(&(*self.ml_dsa_65_seed).into());
        let ml_sig = ml_dsa_sk.sign(&payload).encode().to_vec();

        HybridSignature {
            ed25519_sig: ed_sig,
            ml_dsa_65_sig: ml_sig,
        }
    }

    pub(crate) fn to_secret_blob(&self) -> SecretIdentityBlob {
        SecretIdentityBlob {
            ed25519_seed: *self.ed25519_seed,
            ml_dsa_65_seed: *self.ml_dsa_65_seed,
            x25519_secret: *self.x25519_secret,
            ml_kem_768_dk: self.ml_kem_768_dk.to_vec(),
            ml_kem_768_ek: self.public_bundle.ml_kem_768_pk.clone(),
        }
    }

    pub(crate) fn from_secret_blob(blob: SecretIdentityBlob) -> Self {
        let ed_sk = SigningKey::from_bytes(&blob.ed25519_seed);
        let ed_pk = ed_sk.verifying_key().to_bytes().to_vec();

        let ml_dsa_sk = MlDsaSigningKey::<MlDsa65>::new(&blob.ml_dsa_65_seed.into());
        let ml_dsa_pk = ml_dsa_sk.verifying_key().to_bytes().to_vec();

        let x25519_sk = X25519StaticSecret::from(blob.x25519_secret);
        let x25519_pk = X25519PublicKey::from(&x25519_sk).as_bytes().to_vec();

        let public_bundle = HybridPublicBundle {
            ed25519_pk: ed_pk,
            ml_dsa_65_pk: ml_dsa_pk,
            x25519_pk,
            ml_kem_768_pk: blob.ml_kem_768_ek.clone(),
        };
        let agent_id = public_bundle.derive_agent_id();

        Self {
            ed25519_seed: Zeroizing::new(blob.ed25519_seed),
            ml_dsa_65_seed: Zeroizing::new(blob.ml_dsa_65_seed),
            x25519_secret: Zeroizing::new(blob.x25519_secret),
            ml_kem_768_dk: Zeroizing::new(blob.ml_kem_768_dk.clone()),
            public_bundle,
            agent_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_sign_verify_and_detect_tampering() {
        let id = HybridIdentity::generate();
        let domain = b"agentmesh-test-v1";
        let msg = b"hello post-quantum mesh";

        let sig = id.sign(domain, msg);
        assert!(id.public_bundle().verify(domain, msg, &sig).is_ok());

        // Tampered message must fail
        assert!(
            id.public_bundle()
                .verify(domain, b"tampered", &sig)
                .is_err()
        );

        // Tampered domain must fail
        assert!(
            id.public_bundle()
                .verify(b"other-domain", msg, &sig)
                .is_err()
        );

        // Tampered Ed25519 signature must fail
        let mut bad_ed = sig.clone();
        bad_ed.ed25519_sig[0] ^= 0xFF;
        assert!(id.public_bundle().verify(domain, msg, &bad_ed).is_err());

        // Tampered ML-DSA-65 signature must fail
        let mut bad_ml = sig;
        bad_ml.ml_dsa_65_sig[0] ^= 0xFF;
        assert!(id.public_bundle().verify(domain, msg, &bad_ml).is_err());
    }
}
