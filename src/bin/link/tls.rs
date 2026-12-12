use super::*;
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    server::WebPkiClientVerifier,
};
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
pub type Secure = TlsStream<TcpStream>;
pub async fn handshake(
    server: bool,
    remote: SocketAddr,
    files: &[String],
) -> Result<(Secure, [u8; 64])> {
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(&files[0])? {
        roots.add(c?)?;
    }
    let cert = CertificateDer::pem_file_iter(&files[1])?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(&files[2])?;
    #[allow(deprecated)] // Explicit classical TLS 1.3 provider.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let versions = &[&rustls::version::TLS13];
    if server {
        let auth = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()?;
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)?
            .with_client_cert_verifier(auth)
            .with_single_cert(cert, key)?;
        let acceptor = TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind(remote).await?;
        loop {
            let (tcp, _) = listener.accept().await?;
            if let Ok(Ok(s)) =
                tokio::time::timeout(Duration::from_secs(5), acceptor.accept(tcp)).await
            {
                let keys = s.get_ref().1.export_keying_material(
                    [0u8; 64],
                    b"EXPORTER-MyTunnel-v1",
                    None,
                )?;
                return Ok((s.into(), keys));
            }
        }
    } else {
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)?
            .with_root_certificates(roots)
            .with_client_auth_cert(cert, key)?;
        let tcp = TcpStream::connect(remote).await?;
        let s = TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from(files[3].clone())?, tcp)
            .await?;
        let keys =
            s.get_ref()
                .1
                .export_keying_material([0u8; 64], b"EXPORTER-MyTunnel-v1", None)?;
        Ok((s.into(), keys))
    }
}
