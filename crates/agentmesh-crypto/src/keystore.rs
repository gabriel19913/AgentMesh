use crate::error::{CryptoError, Result};
use crate::identity::{HybridIdentity, SecretIdentityBlob};
use argon2::Argon2;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const KEYRING_SERVICE: &str = "agentmesh";
const KEYRING_ACCOUNT: &str = "master_identity_key";

#[derive(Serialize, Deserialize)]
struct EncryptedKeystoreFile {
    version: u8,
    salt: [u8; 16],
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

/// Secure keystore supporting OS Keychain (`keyring`) with encrypted file fallback
/// (`Argon2id + XChaCha20-Poly1305`) for headless/VPS/CI environments.
pub struct KeyStore {
    keystore_path: PathBuf,
    passphrase_file: Option<PathBuf>,
    headless: bool,
}

impl KeyStore {
    pub fn new(data_dir: &Path, passphrase_file: Option<PathBuf>, headless: bool) -> Self {
        Self {
            keystore_path: data_dir.join("identity.key.enc"),
            passphrase_file,
            headless,
        }
    }

    /// Resolve passphrase for headless/VPS mode from:
    /// 1. Explicit `--passphrase-file`
    /// 2. `AGENTMESH_KEYSTORE_PASSPHRASE_FILE` env var
    /// 3. systemd `CREDENTIALS_DIRECTORY/master.key`
    pub fn resolve_passphrase_file(&self) -> Option<PathBuf> {
        if let Some(p) = &self.passphrase_file {
            return Some(p.clone());
        }
        if let Ok(p) = std::env::var("AGENTMESH_KEYSTORE_PASSPHRASE_FILE") {
            return Some(PathBuf::from(p));
        }
        if let Ok(dir) = std::env::var("CREDENTIALS_DIRECTORY") {
            let candidate = PathBuf::from(dir).join("master.key");
            if candidate.exists() {
                return Some(candidate);
            }
        }
        None
    }

    fn load_passphrase(&self) -> Result<Zeroizing<String>> {
        if let Some(path) = self.resolve_passphrase_file() {
            let raw = fs::read_to_string(&path).map_err(|e| {
                CryptoError::KeyStoreError(format!("failed reading passphrase file: {e}"))
            })?;
            return Ok(Zeroizing::new(raw.trim().to_string()));
        }

        if !self.headless {
            if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT) {
                if let Ok(secret) = entry.get_password() {
                    return Ok(Zeroizing::new(secret));
                }
                // Generate and store a random 256-bit master secret in OS Keychain
                let mut key_bytes = Zeroizing::new([0u8; 32]);
                OsRng.fill_bytes(&mut *key_bytes);
                let secret_hex = Zeroizing::new(hex::encode(&*key_bytes));
                if entry.set_password(&secret_hex).is_ok() {
                    return Ok(secret_hex);
                }
            }
        }

        Err(CryptoError::KeyStoreError(
            "no OS keychain or passphrase file available; set --passphrase-file or AGENTMESH_KEYSTORE_PASSPHRASE_FILE".into(),
        ))
    }

    fn derive_key(passphrase: &str, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>> {
        let mut key = Zeroizing::new([0u8; 32]);
        Argon2::default()
            .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
            .map_err(|e| CryptoError::KeyStoreError(format!("argon2id kdf failed: {e}")))?;
        Ok(key)
    }

    /// Derive a 32-byte storage encryption key for `agentmesh-store` field-level AEAD.
    pub fn derive_store_key(&self) -> Result<Zeroizing<[u8; 32]>> {
        let pass = self.load_passphrase()?;
        let salt = *b"agentmesh-store1";
        Self::derive_key(&pass, &salt)
    }

    /// Encrypt and persist a `HybridIdentity` to disk.
    pub fn save_identity(&self, identity: &HybridIdentity) -> Result<()> {
        let pass = self.load_passphrase()?;
        let blob = identity.to_secret_blob();
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&blob).map_err(|e| CryptoError::Serialization(e.to_string()))?,
        );

        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_bytes);

        let key = Self::derive_key(&pass, &salt)?;
        let cipher = XChaCha20Poly1305::new(key.as_ref().into());
        let ciphertext = cipher
            .encrypt(XNonce::from_slice(&nonce_bytes), plaintext.as_ref())
            .map_err(|_| CryptoError::AeadError)?;

        let file_obj = EncryptedKeystoreFile {
            version: 1,
            salt,
            nonce: nonce_bytes,
            ciphertext,
        };
        if let Some(parent) = self.keystore_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| CryptoError::KeyStoreError(format!("create data_dir: {e}")))?;
        }
        let encoded = serde_json::to_vec_pretty(&file_obj)
            .map_err(|e| CryptoError::Serialization(e.to_string()))?;
        fs::write(&self.keystore_path, encoded)
            .map_err(|e| CryptoError::KeyStoreError(format!("write keystore: {e}")))?;
        Ok(())
    }

    /// Decrypt and load `HybridIdentity` from disk.
    pub fn load_identity(&self) -> Result<HybridIdentity> {
        let pass = self.load_passphrase()?;
        let data = fs::read(&self.keystore_path)
            .map_err(|e| CryptoError::KeyStoreError(format!("read keystore: {e}")))?;
        let file_obj: EncryptedKeystoreFile = serde_json::from_slice(&data)
            .map_err(|e| CryptoError::Serialization(e.to_string()))?;

        let key = Self::derive_key(&pass, &file_obj.salt)?;
        let cipher = XChaCha20Poly1305::new(key.as_ref().into());
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&file_obj.nonce),
                    file_obj.ciphertext.as_ref(),
                )
                .map_err(|_| CryptoError::AeadError)?,
        );
        let blob: SecretIdentityBlob = serde_json::from_slice(&plaintext)
            .map_err(|e| CryptoError::Serialization(e.to_string()))?;
        Ok(HybridIdentity::from_secret_blob(blob))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn headless_keystore_roundtrip() {
        let dir = tempdir().expect("tempdir");
        let pass_file = dir.path().join("master.key");
        fs::write(&pass_file, "super-secret-passphrase-for-test").expect("write pass");

        let ks = KeyStore::new(dir.path(), Some(pass_file), true);
        let id = HybridIdentity::generate();
        ks.save_identity(&id).expect("save");

        let loaded = ks.load_identity().expect("load");
        assert_eq!(id.agent_id(), loaded.agent_id());
        assert_eq!(id.public_bundle(), loaded.public_bundle());
    }
}
