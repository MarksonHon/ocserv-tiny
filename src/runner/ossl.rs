//! OpenSSL DTLS 1.2 server setup, including the two ways clients key it.
//!
//! Neither needs the certificate: OpenConnect uses a PSK exported from the TLS
//! connection, AnyConnect "resumes" a session built from a secret sent over TLS.

use anyhow::{Result, ensure};
use foreign_types::{ForeignType, ForeignTypeRef};
use libc::{c_int, c_uchar, c_uint};
use openssl::error::ErrorStack;
use openssl::ex_data::Index;
use openssl::ssl::{
    Ssl, SslContext, SslContextBuilder, SslMethod, SslMode, SslOptions, SslRef, SslSession,
    SslSessionCacheMode, SslVerifyMode, SslVersion,
};

use super::hub::DtlsKeys;

const ID_CONTEXT: &[u8] = b"ocserv-tiny";
const DTLS_CTRL_HANDLE_TIMEOUT: c_int = 74;
/// `SSL_OP_BIT(0)`, missing from `openssl-sys`.
const NO_EXTENDED_MASTER_SECRET: u64 = 1;
const CIPHERS: &str = "PSK-AES256-GCM-SHA384:PSK-AES128-GCM-SHA256:PSK-CHACHA20-POLY1305:\
                       AES256-GCM-SHA384:AES128-GCM-SHA256:\
                       ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256";

unsafe extern "C" {
    fn SSL_SESSION_new() -> *mut openssl_sys::SSL_SESSION;
    fn SSL_SESSION_set_protocol_version(
        session: *mut openssl_sys::SSL_SESSION,
        version: c_int,
    ) -> c_int;
    fn SSL_SESSION_set_cipher(
        session: *mut openssl_sys::SSL_SESSION,
        cipher: *const openssl_sys::SSL_CIPHER,
    ) -> c_int;
    fn SSL_SESSION_set1_master_key(
        session: *mut openssl_sys::SSL_SESSION,
        key: *const c_uchar,
        length: usize,
    ) -> c_int;
    fn SSL_SESSION_set1_id(
        session: *mut openssl_sys::SSL_SESSION,
        id: *const c_uchar,
        length: c_uint,
    ) -> c_int;
    fn SSL_SESSION_set1_id_context(
        session: *mut openssl_sys::SSL_SESSION,
        context: *const c_uchar,
        length: c_uint,
    ) -> c_int;
    fn SSL_CIPHER_find(
        ssl: *mut openssl_sys::SSL,
        code: *const c_uchar,
    ) -> *const openssl_sys::SSL_CIPHER;
}

struct Peer {
    id: [u8; 32],
    keys: DtlsKeys,
}

pub struct Context {
    context: SslContext,
    peer: Index<Ssl, Peer>,
}

/// Builds the session the client believes it is resuming.
fn resumed_session(ssl: &SslRef, id: &[u8], master: &[u8; 48], cipher: u16) -> Option<SslSession> {
    let code = cipher.to_be_bytes();
    // SAFETY: the pointers are valid for the given lengths and OpenSSL copies them.
    // The new session is owned by the returned value, which frees it on failure.
    unsafe {
        let raw = SSL_SESSION_new();
        if raw.is_null() {
            return None;
        }
        let session = SslSession::from_ptr(raw);
        let cipher = SSL_CIPHER_find(ssl.as_ptr(), code.as_ptr());
        let ok = !cipher.is_null()
            && SSL_SESSION_set_protocol_version(raw, openssl_sys::DTLS1_2_VERSION) == 1
            && SSL_SESSION_set_cipher(raw, cipher) == 1
            && SSL_SESSION_set1_master_key(raw, master.as_ptr(), master.len()) == 1
            && SSL_SESSION_set1_id(raw, id.as_ptr(), id.len() as c_uint) == 1
            && SSL_SESSION_set1_id_context(raw, ID_CONTEXT.as_ptr(), ID_CONTEXT.len() as c_uint)
                == 1;
        ok.then_some(session)
    }
}

impl Context {
    pub fn new() -> Result<Context> {
        let peer: Index<Ssl, Peer> = Ssl::new_ex_index()?;
        let mut builder = SslContextBuilder::new(SslMethod::dtls())?;
        builder.set_min_proto_version(Some(SslVersion::DTLS1_2))?;
        builder.set_max_proto_version(Some(SslVersion::DTLS1_2))?;
        builder.set_cipher_list(CIPHERS)?;
        builder.set_verify(SslVerifyMode::NONE);
        builder.set_options(
            SslOptions::NO_QUERY_MTU
                | SslOptions::NO_TICKET
                | SslOptions::NO_RENEGOTIATION
                // The fabricated session carries no extended master secret.
                | SslOptions::from_bits_retain(NO_EXTENDED_MASTER_SECRET),
        );
        builder.set_mode(SslMode::AUTO_RETRY);
        builder.set_session_id_context(ID_CONTEXT)?;
        builder
            .set_session_cache_mode(SslSessionCacheMode::SERVER | SslSessionCacheMode::NO_INTERNAL);
        builder.set_psk_server_callback(move |ssl, _identity, out| {
            match ssl.ex_data(peer).map(|p| &p.keys) {
                Some(DtlsKeys::Psk(key)) if out.len() >= key.len() => {
                    out[..key.len()].copy_from_slice(key);
                    Ok(key.len())
                }
                _ => Ok(0),
            }
        });
        // SAFETY: the returned session is new and belongs only to this handshake.
        unsafe {
            builder.set_get_session_callback(move |ssl, id| {
                let found = ssl.ex_data(peer)?;
                match &found.keys {
                    DtlsKeys::Resume { master, cipher } if id == found.id => {
                        resumed_session(ssl, id, master, *cipher)
                    }
                    _ => None,
                }
            });
        }
        Ok(Context {
            context: builder.build(),
            peer,
        })
    }

    pub fn accept_state(&self, id: [u8; 32], keys: DtlsKeys, mtu: u32) -> Result<Ssl> {
        let mut ssl = Ssl::new(&self.context)?;
        ssl.set_ex_data(self.peer, Peer { id, keys });
        ssl.set_mtu(mtu)?;
        ssl.set_accept_state();
        Ok(ssl)
    }
}

/// Retransmits handshake messages that are overdue.
pub fn handle_timeout(ssl: &SslRef) -> Result<()> {
    // SAFETY: a plain control call on a live SSL object.
    let result = unsafe {
        openssl_sys::SSL_ctrl(
            ssl.as_ptr(),
            DTLS_CTRL_HANDLE_TIMEOUT,
            0,
            std::ptr::null_mut(),
        )
    };
    let errors = ErrorStack::get();
    ensure!(result >= 0, "DTLS handshake timed out: {errors}");
    Ok(())
}
