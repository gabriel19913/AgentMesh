use crate::session::HybridSession;
use agentmesh_core::{CoreError, Result};
use agentmesh_crypto::{HybridIdentity, HybridPublicBundle, HybridSignature};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem};
use ml_kem::{
    Ciphertext, DecapsulationKey, EncapsulationKey, KeyExport as _, MlKem768, TryKeyInit as _,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
const HANDSHAKE_SIG_DOMAIN: &[u8] = b"agentmesh-handshake-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeMessage1 {
    pub noise_msg1: Vec<u8>,
    pub ml_kem_ek: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeMessage2 {
    pub noise_msg2: Vec<u8>,
    pub ml_kem_ct: Vec<u8>,
    pub responder_bundle: HybridPublicBundle,
    pub signature: HybridSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeMessage3 {
    pub noise_msg3: Vec<u8>,
    pub initiator_bundle: HybridPublicBundle,
    pub signature: HybridSignature,
}

/// Initiator state for the 3-message hybrid `Noise_XX` + `ML-KEM-768` handshake (FR-04).
pub struct HandshakeInitiator {
    noise: snow::HandshakeState,
    ml_kem_dk: DecapsulationKey<MlKem768>,
    ml_kem_ek_bytes: Vec<u8>,
    transcript: Sha256,
}

impl HandshakeInitiator {
    pub fn start(local_identity: &HybridIdentity) -> Result<(Self, HandshakeMessage1)> {
        let params: snow::params::NoiseParams = NOISE_PATTERN
            .parse()
            .map_err(|e| CoreError::TransportError(format!("noise params: {e}")))?;
        let mut noise = snow::Builder::new(params)
            .local_private_key(local_identity.x25519_secret_bytes())
            .build_initiator()
            .map_err(|e| CoreError::TransportError(format!("noise initiator: {e}")))?;

        let mut buf = vec![0u8; 1024];
        let len = noise
            .write_message(&[], &mut buf)
            .map_err(|e| CoreError::TransportError(format!("noise msg1: {e}")))?;
        buf.truncate(len);

        let (dk, ek) = MlKem768::generate_keypair();
        let ek_bytes = ek.to_bytes().to_vec();

        let mut transcript = Sha256::new();
        transcript.update(&buf);
        transcript.update(&ek_bytes);

        let msg1 = HandshakeMessage1 {
            noise_msg1: buf,
            ml_kem_ek: ek_bytes.clone(),
        };

        Ok((
            Self {
                noise,
                ml_kem_dk: dk,
                ml_kem_ek_bytes: ek_bytes,
                transcript,
            },
            msg1,
        ))
    }

    pub fn finish(
        mut self,
        local_identity: &HybridIdentity,
        msg2: &HandshakeMessage2,
    ) -> Result<(HandshakeMessage3, HybridSession, HybridPublicBundle)> {
        let mut payload_buf = vec![0u8; 1024];
        let _ = self
            .noise
            .read_message(&msg2.noise_msg2, &mut payload_buf)
            .map_err(|e| CoreError::TransportError(format!("noise msg2 read: {e}")))?;

        self.transcript.update(&msg2.noise_msg2);
        self.transcript.update(&msg2.ml_kem_ct);
        let h2: [u8; 32] = self.transcript.clone().finalize().into();

        // Verify responder's dual signature (Ed25519 + ML-DSA-65) over transcript hash
        msg2.responder_bundle
            .verify(HANDSHAKE_SIG_DOMAIN, &h2, &msg2.signature)
            .map_err(|e| CoreError::TransportError(format!("responder sig invalid: {e}")))?;

        // Decapsulate ML-KEM-768 ciphertext
        let ct = Ciphertext::<MlKem768>::try_from(msg2.ml_kem_ct.as_slice())
            .map_err(|_| CoreError::TransportError("invalid ml-kem-768 ciphertext len".into()))?;
        let ml_kem_ss = self.ml_kem_dk.decapsulate(&ct);

        // Produce Noise msg 3
        let mut msg3_buf = vec![0u8; 1024];
        let len = self
            .noise
            .write_message(&[], &mut msg3_buf)
            .map_err(|e| CoreError::TransportError(format!("noise msg3 write: {e}")))?;
        msg3_buf.truncate(len);

        self.transcript.update(&msg3_buf);
        let h3: [u8; 32] = self.transcript.finalize().into();
        let sig_a = local_identity.sign(HANDSHAKE_SIG_DOMAIN, &h3);

        let noise_hash = self.noise.get_handshake_hash().to_vec();
        let _transport = self
            .noise
            .into_transport_mode()
            .map_err(|e| CoreError::TransportError(format!("noise transport: {e}")))?;

        // Derive hybrid session keys: SS_final = HKDF(salt = h3, ikm = noise_hash || ml_kem_ss)
        let session = derive_hybrid_session(&h3, &noise_hash, ml_kem_ss.as_slice(), true)?;

        let _ = &self.ml_kem_ek_bytes;
        let msg3 = HandshakeMessage3 {
            noise_msg3: msg3_buf,
            initiator_bundle: local_identity.public_bundle().clone(),
            signature: sig_a,
        };

        Ok((msg3, session, msg2.responder_bundle.clone()))
    }
}

/// Responder state for the 3-message hybrid `Noise_XX` + `ML-KEM-768` handshake (FR-04).
pub struct HandshakeResponder {
    noise: snow::HandshakeState,
    ml_kem_ss: Zeroizing<Vec<u8>>,
    transcript: Sha256,
}

impl HandshakeResponder {
    pub fn respond(
        local_identity: &HybridIdentity,
        msg1: &HandshakeMessage1,
    ) -> Result<(Self, HandshakeMessage2)> {
        let params: snow::params::NoiseParams = NOISE_PATTERN
            .parse()
            .map_err(|e| CoreError::TransportError(format!("noise params: {e}")))?;
        let mut noise = snow::Builder::new(params)
            .local_private_key(local_identity.x25519_secret_bytes())
            .build_responder()
            .map_err(|e| CoreError::TransportError(format!("noise responder: {e}")))?;

        let mut payload_buf = vec![0u8; 1024];
        let _ = noise
            .read_message(&msg1.noise_msg1, &mut payload_buf)
            .map_err(|e| CoreError::TransportError(format!("noise msg1 read: {e}")))?;

        let mut transcript = Sha256::new();
        transcript.update(&msg1.noise_msg1);
        transcript.update(&msg1.ml_kem_ek);

        // Encapsulate ML-KEM-768 shared secret against initiator's ephemeral ek
        let ek = EncapsulationKey::<MlKem768>::new_from_slice(&msg1.ml_kem_ek)
            .map_err(|_| CoreError::TransportError("invalid ml-kem-768 ek len".into()))?;
        let (ct, ss) = ek.encapsulate();
        let ct_bytes = ct.as_slice().to_vec();

        // Produce Noise msg 2
        let mut msg2_buf = vec![0u8; 1024];
        let len = noise
            .write_message(&[], &mut msg2_buf)
            .map_err(|e| CoreError::TransportError(format!("noise msg2 write: {e}")))?;
        msg2_buf.truncate(len);

        transcript.update(&msg2_buf);
        transcript.update(&ct_bytes);
        let h2: [u8; 32] = transcript.clone().finalize().into();

        let sig_b = local_identity.sign(HANDSHAKE_SIG_DOMAIN, &h2);
        let msg2 = HandshakeMessage2 {
            noise_msg2: msg2_buf,
            ml_kem_ct: ct_bytes,
            responder_bundle: local_identity.public_bundle().clone(),
            signature: sig_b,
        };

        Ok((
            Self {
                noise,
                ml_kem_ss: Zeroizing::new(ss.as_slice().to_vec()),
                transcript,
            },
            msg2,
        ))
    }

    pub fn finish(
        mut self,
        msg3: &HandshakeMessage3,
    ) -> Result<(HybridSession, HybridPublicBundle)> {
        let mut payload_buf = vec![0u8; 1024];
        let _ = self
            .noise
            .read_message(&msg3.noise_msg3, &mut payload_buf)
            .map_err(|e| CoreError::TransportError(format!("noise msg3 read: {e}")))?;

        self.transcript.update(&msg3.noise_msg3);
        let h3: [u8; 32] = self.transcript.finalize().into();

        // Verify initiator's dual signature (Ed25519 + ML-DSA-65)
        msg3.initiator_bundle
            .verify(HANDSHAKE_SIG_DOMAIN, &h3, &msg3.signature)
            .map_err(|e| CoreError::TransportError(format!("initiator sig invalid: {e}")))?;

        let noise_hash = self.noise.get_handshake_hash().to_vec();
        let _transport = self
            .noise
            .into_transport_mode()
            .map_err(|e| CoreError::TransportError(format!("noise transport: {e}")))?;

        let session = derive_hybrid_session(&h3, &noise_hash, &self.ml_kem_ss, false)?;
        Ok((session, msg3.initiator_bundle.clone()))
    }
}

fn derive_hybrid_session(
    transcript_hash: &[u8; 32],
    noise_hash: &[u8],
    ml_kem_ss: &[u8],
    is_initiator: bool,
) -> Result<HybridSession> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(noise_hash.len() + ml_kem_ss.len()));
    ikm.extend_from_slice(noise_hash);
    ikm.extend_from_slice(ml_kem_ss);

    let hk = Hkdf::<Sha256>::new(Some(transcript_hash), &ikm);
    let mut key_i2r = Zeroizing::new([0u8; 32]);
    let mut key_r2i = Zeroizing::new([0u8; 32]);
    hk.expand(b"agentmesh-session-i2r-v1", &mut *key_i2r)
        .map_err(|_| CoreError::TransportError("hkdf expand i2r failed".into()))?;
    hk.expand(b"agentmesh-session-r2i-v1", &mut *key_r2i)
        .map_err(|_| CoreError::TransportError("hkdf expand r2i failed".into()))?;

    if is_initiator {
        Ok(HybridSession::new(*key_i2r, *key_r2i))
    } else {
        Ok(HybridSession::new(*key_r2i, *key_i2r))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_noise_ml_kem_handshake_and_e2ee_roundtrip() {
        let alice = HybridIdentity::generate();
        let bob = HybridIdentity::generate();

        let (init, m1) = HandshakeInitiator::start(&alice).expect("start");
        let (resp, m2) = HandshakeResponder::respond(&bob, &m1).expect("respond");
        let (m3, mut alice_sess, bob_pub) = init.finish(&alice, &m2).expect("init finish");
        let (mut bob_sess, alice_pub) = resp.finish(&m3).expect("resp finish");

        assert_eq!(bob_pub.derive_agent_id(), bob.agent_id());
        assert_eq!(alice_pub.derive_agent_id(), alice.agent_id());

        let ct = alice_sess.encrypt(b"hello from alice").expect("encrypt");
        let pt = bob_sess.decrypt(&ct).expect("decrypt");
        assert_eq!(pt, b"hello from alice");

        let ct2 = bob_sess.encrypt(b"hello from bob").expect("encrypt");
        let pt2 = alice_sess.decrypt(&ct2).expect("decrypt");
        assert_eq!(pt2, b"hello from bob");
    }
}
