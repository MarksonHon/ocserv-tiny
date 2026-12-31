//! Holds the TLS private key and signs handshakes on behalf of the runner.

use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result, ensure};
use rustls::SignatureScheme;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::{CertifiedKey, SigningKey};

const SCHEMES: [SignatureScheme; 9] = [
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA512,
];

pub struct Identity {
    pub certificates: Vec<Vec<u8>>,
    key: Arc<dyn SigningKey>,
}

impl Identity {
    pub fn load(certificate_path: &str, key_path: &str) -> Result<Identity> {
        ensure!(
            !certificate_path.is_empty() && !key_path.is_empty(),
            "set certificate_path and private_key_path first"
        );
        let certificates = CertificateDer::pem_file_iter(certificate_path)
            .and_then(|i| i.collect::<Result<Vec<_>, _>>())
            .with_context(|| format!("cannot read certificate {certificate_path}"))?;
        ensure!(
            !certificates.is_empty(),
            "no certificate in {certificate_path}"
        );
        let key = PrivateKeyDer::from_pem_file(key_path)
            .with_context(|| format!("cannot read private key {key_path}"))?;
        let key = rustls::crypto::ring::sign::any_supported_type(&key)
            .context("unsupported private key type")?;
        CertifiedKey::new(certificates.clone(), key.clone())
            .keys_match()
            .context("the private key does not match the certificate")?;
        Ok(Identity {
            certificates: certificates.iter().map(|c| c.to_vec()).collect(),
            key,
        })
    }

    pub fn schemes(&self) -> Vec<u16> {
        SCHEMES
            .iter()
            .filter(|s| self.key.choose_scheme(&[**s]).is_some())
            .map(|s| u16::from(*s))
            .collect()
    }

    pub fn algorithm(&self) -> u8 {
        u8::from(self.key.algorithm())
    }

    /// Signs only data shaped like a server side TLS handshake signature.
    pub fn sign(&self, scheme: u16, message: &[u8]) -> Option<Vec<u8>> {
        if !is_server_handshake(message) {
            return None;
        }
        let signer = self.key.choose_scheme(&[SignatureScheme::from(scheme)])?;
        signer.sign(message).ok()
    }
}

fn is_server_handshake(message: &[u8]) -> bool {
    const CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify\0";
    let tls13 = || {
        let padding = message.get(..64)?;
        let rest = message.get(64..)?.strip_prefix(CONTEXT)?;
        Some(padding.iter().all(|b| *b == 0x20) && matches!(rest.len(), 32 | 48))
    };
    // TLS 1.2 ServerKeyExchange: two randoms, "named_curve", group and public key.
    let tls12 =
        message.len() > 68 && message[64] == 3 && message.len() == 68 + usize::from(message[67]);
    tls13().unwrap_or(false) || tls12
}

/// Simple token bucket that bounds how fast the runner can request signatures.
pub struct Budget {
    tokens: f64,
    last: Instant,
}

impl Budget {
    const RATE: f64 = 100.0;
    const BURST: f64 = 500.0;

    pub fn new() -> Budget {
        Budget {
            tokens: Self::BURST,
            last: Instant::now(),
        }
    }

    pub fn take(&mut self) -> bool {
        let now = Instant::now();
        let refill = now.duration_since(self.last).as_secs_f64() * Self::RATE;
        self.tokens = (self.tokens + refill).min(Self::BURST);
        self.last = now;
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

impl Default for Budget {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::is_server_handshake;

    #[test]
    fn only_server_handshake_data_is_signable() {
        let mut tls13 = vec![0x20; 64];
        tls13.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        tls13.extend_from_slice(&[7; 32]);
        assert!(is_server_handshake(&tls13));

        let mut tls12 = vec![9; 64];
        tls12.extend_from_slice(&[3, 0, 29, 32]);
        tls12.extend_from_slice(&[1; 32]);
        assert!(is_server_handshake(&tls12));

        assert!(!is_server_handshake(b"arbitrary data"));
        let mut client = vec![0x20; 64];
        client.extend_from_slice(b"TLS 1.3, client CertificateVerify\0");
        client.extend_from_slice(&[7; 32]);
        assert!(!is_server_handshake(&client));
    }
}
