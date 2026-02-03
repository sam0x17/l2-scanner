use anyhow::{anyhow, Context, Result};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::rustls::{self, ClientConfig};
use tokio_rustls::TlsConnector;

pub async fn fetch_tls_fingerprint(host: &str, port: u16, timeout_dur: Duration) -> Result<String> {
    let addr = format!("{}:{}", host, port);
    let stream = timeout(timeout_dur, TcpStream::connect(&addr))
        .await
        .context("tcp timeout")??;

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| anyhow!("invalid server name"))?;

    let tls_stream = timeout(timeout_dur, connector.connect(server_name, stream))
        .await
        .context("tls timeout")??;
    let (_, session) = tls_stream.get_ref();
    let certs = session
        .peer_certificates()
        .ok_or_else(|| anyhow!("no peer certs"))?;
    let leaf = certs.first().ok_or_else(|| anyhow!("empty cert chain"))?;
    let mut hasher = Sha256::new();
    hasher.update(leaf.as_ref());
    Ok(hex::encode(hasher.finalize()))
}
