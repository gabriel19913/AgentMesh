use agentmesh_core::{CoreError, Result};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use std::time::Instant;
use zeroize::Zeroizing;

pub const REKEY_MSG_LIMIT: u64 = 1_000;
pub const REKEY_SECS: u64 = 3_600;

/// Active E2EE session using `ChaCha20-Poly1305` with automatic rekeying (SDD Section 2.4).
pub struct HybridSession {
    send_key: Zeroizing<[u8; 32]>,
    recv_key: Zeroizing<[u8; 32]>,
    send_nonce: u64,
    recv_nonce: u64,
    last_rekey: Instant,
}

impl HybridSession {
    pub fn new(send_key: [u8; 32], recv_key: [u8; 32]) -> Self {
        Self {
            send_key: Zeroizing::new(send_key),
            recv_key: Zeroizing::new(recv_key),
            send_nonce: 0,
            recv_nonce: 0,
            last_rekey: Instant::now(),
        }
    }

    fn nonce_bytes(counter: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[4..12].copy_from_slice(&counter.to_be_bytes());
        n
    }

    fn ratchet_key(key: &mut Zeroizing<[u8; 32]>, info: &[u8]) -> Result<()> {
        let hk = Hkdf::<Sha256>::new(None, key.as_ref());
        let mut next = Zeroizing::new([0u8; 32]);
        hk.expand(info, &mut *next)
            .map_err(|_| CoreError::TransportError("rekey hkdf failed".into()))?;
        *key = next;
        Ok(())
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if self.send_nonce >= REKEY_MSG_LIMIT || self.last_rekey.elapsed().as_secs() >= REKEY_SECS {
            Self::ratchet_key(&mut self.send_key, b"agentmesh-rekey-v1")?;
            self.send_nonce = 0;
            self.last_rekey = Instant::now();
        }
        let cipher = ChaCha20Poly1305::new(self.send_key.as_ref().into());
        let nonce_arr = Self::nonce_bytes(self.send_nonce);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_arr), plaintext)
            .map_err(|_| CoreError::TransportError("session encrypt failed".into()))?;
        self.send_nonce += 1;
        Ok(ct)
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if self.recv_nonce >= REKEY_MSG_LIMIT {
            Self::ratchet_key(&mut self.recv_key, b"agentmesh-rekey-v1")?;
            self.recv_nonce = 0;
        }
        let cipher = ChaCha20Poly1305::new(self.recv_key.as_ref().into());
        let nonce_arr = Self::nonce_bytes(self.recv_nonce);
        let pt = cipher
            .decrypt(Nonce::from_slice(&nonce_arr), ciphertext)
            .map_err(|_| CoreError::TransportError("session decrypt failed".into()))?;
        self.recv_nonce += 1;
        Ok(pt)
    }
}
