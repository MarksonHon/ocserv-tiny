//! TLS configuration whose private key operations are delegated to the master.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use rustls::pki_types::CertificateDer;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{ServerConfig, SignatureAlgorithm, SignatureScheme};
use tracing::warn;

use crate::ipc::{Channel, RunnerConfig, SignReply, SignRequest};

pub struct RemoteSigner {
    channel: Mutex<Channel>,
    next_id: AtomicU64,
}

impl std::fmt::Debug for RemoteSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RemoteSigner")
    }
}

impl RemoteSigner {
    pub fn new(channel: Channel) -> Result<RemoteSigner> {
        channel.set_receive_timeout(5)?;
        Ok(RemoteSigner {
            channel: Mutex::new(channel),
            next_id: AtomicU64::new(1),
        })
    }

    fn sign(&self, scheme: SignatureScheme, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let failed = || rustls::Error::General("the master did not sign the handshake".into());
        let request = SignRequest {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            scheme: u16::from(scheme),
            message: message.to_vec(),
        };
        let channel = self.channel.lock().map_err(|_| failed())?;
        channel.send(&request).map_err(|_| failed())?;
        loop {
            match channel.recv::<SignReply>() {
                // A reply to an earlier request that timed out.
                Ok(Some((reply, _))) if reply.id < request.id => continue,
                Ok(Some((reply, _))) if reply.id == request.id => {
                    return reply.signature.ok_or_else(failed);
                }
                other => {
                    warn!(timeout = other.is_err(), "signing failed");
                    return Err(failed());
                }
            }
        }
    }
}

#[derive(Debug)]
struct RemoteKey {
    signer: Arc<RemoteSigner>,
    schemes: Vec<SignatureScheme>,
    algorithm: SignatureAlgorithm,
}

impl SigningKey for RemoteKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = *self.schemes.iter().find(|s| offered.contains(s))?;
        Some(Box::new(RemoteOperation {
            signer: self.signer.clone(),
            scheme,
        }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }
}

#[derive(Debug)]
struct RemoteOperation {
    signer: Arc<RemoteSigner>,
    scheme: SignatureScheme,
}

impl Signer for RemoteOperation {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        tokio::task::block_in_place(|| self.signer.sign(self.scheme, message))
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[derive(Debug)]
struct Resolver(Arc<CertifiedKey>);

impl ResolvesServerCert for Resolver {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

pub fn server_config(
    config: &RunnerConfig,
    signer: Arc<RemoteSigner>,
) -> Result<Arc<ServerConfig>> {
    let certificates = config
        .certificates
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let key = Arc::new(RemoteKey {
        signer,
        schemes: config
            .signature_schemes
            .iter()
            .map(|s| SignatureScheme::from(*s))
            .collect(),
        algorithm: SignatureAlgorithm::from(config.signature_algorithm),
    });
    // `ring` cross-compiles with `zig cc`; its only drawback is the missing
    // post-quantum key exchange, which is what the deprecation is about.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Resolver(Arc::new(CertifiedKey::new(
            certificates,
            key,
        )))));
    Ok(Arc::new(server))
}
