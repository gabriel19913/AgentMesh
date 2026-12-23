use agentmesh_core::{CoreError, Result};
use quinn::{Endpoint, ServerConfig};
use std::net::SocketAddr;
use std::sync::Arc;

/// Direct QUIC/TLS 1.3 transport for LAN, Tailscale, or public-IP VPS peers.
/// Uses an ephemeral self-signed TLS 1.3 certificate because peer authentication
/// is cryptographically bound inside the hybrid `Noise_XX + ML-KEM-768` tunnel.
pub fn bind_quic_direct_server(bind_addr: SocketAddr) -> Result<Endpoint> {
    let cert = rcgen::generate_simple_self_signed(vec!["agentmesh.local".into()])
        .map_err(|e| CoreError::TransportError(format!("rcgen cert: {e}")))?;
    let cert_der = rustls::pki_types::CertificateDer::from(cert.cert);
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
    );

    // Outer QUIC TLS 1.3 uses ring for pure-Rust portability; post-quantum security
    // is enforced inside the hybrid Noise_XX + ML-KEM-768 + ML-DSA-65 tunnel.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_crypto = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| CoreError::TransportError(format!("rustls versions: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| CoreError::TransportError(format!("rustls server config: {e}")))?;

    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto)
        .map_err(|e| CoreError::TransportError(format!("quinn server config: {e}")))?;
    let server_config = ServerConfig::with_crypto(Arc::new(quic_crypto));

    Endpoint::server(server_config, bind_addr)
        .map_err(|e| CoreError::TransportError(format!("quinn bind {bind_addr}: {e}")))
}
