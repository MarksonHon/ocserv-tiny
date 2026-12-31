//! The unprivileged process that talks to the network.

mod cstp;
mod dtls;
mod http;
mod hub;
mod ossl;
mod tls;
mod tunnel;
mod xml;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rustls::ServerConfig;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use crate::ipc::{Channel, Grant, RunnerConfig, ToMaster, ToRunner};
use crate::sys;
use hub::Hub;
use tls::RemoteSigner;

const MAX_CONNECTIONS: usize = 4096;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_REQUESTS: usize = 16;
const MASTER_TIMEOUT: Duration = Duration::from_secs(30);

enum Reply {
    Auth(Option<String>),
    Connect(Option<Box<Grant>>),
}

struct Settings {
    config: RunnerConfig,
    tls: Arc<ServerConfig>,
    /// SHA-1 of the server certificate, which AnyConnect expects in a cookie.
    certificate_hash: String,
}

struct Shared {
    settings: RwLock<Arc<Settings>>,
    hub: Arc<Hub>,
    master: Channel,
    signer: Arc<RemoteSigner>,
    requests: Mutex<HashMap<u64, oneshot::Sender<Reply>>>,
    next_request: AtomicU64,
}

impl Shared {
    fn settings(&self) -> Arc<Settings> {
        self.settings
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    async fn ask(&self, message: impl FnOnce(u64) -> ToMaster) -> Result<Reply> {
        let request = self.next_request.fetch_add(1, Ordering::Relaxed);
        let (sender, receiver) = oneshot::channel();
        let requests = || {
            self.requests
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        requests().insert(request, sender);
        let reply = match self.master.send(&message(request)) {
            Ok(()) => tokio::time::timeout(MASTER_TIMEOUT, receiver)
                .await
                .map_err(|_| anyhow!("the master did not answer"))
                .and_then(|r| r.context("request dropped")),
            Err(error) => Err(error),
        };
        requests().remove(&request);
        reply
    }

    fn answer(&self, request: u64, reply: Reply) {
        let sender = self
            .requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&request);
        if let Some(sender) = sender {
            let _ = sender.send(reply);
        }
    }

    async fn authenticate(
        &self,
        credentials: xml::Credentials,
        peer: IpAddr,
    ) -> Result<Option<String>> {
        if credentials.username.len() > crate::ipc::MAX_USERNAME
            || credentials.password.len() > crate::ipc::MAX_PASSWORD
        {
            return Ok(None);
        }
        let reply = self
            .ask(|request| ToMaster::Auth {
                request,
                username: credentials.username.clone(),
                password: credentials.password.to_string(),
                peer,
            })
            .await?;
        match reply {
            Reply::Auth(cookie) => Ok(cookie),
            Reply::Connect(_) => bail!("unexpected reply"),
        }
    }

    async fn connect(&self, cookie: &str, peer: IpAddr) -> Result<Option<Box<Grant>>> {
        if cookie.len() > 128 {
            return Ok(None);
        }
        let reply = self
            .ask(|request| ToMaster::Connect {
                request,
                cookie: cookie.to_string(),
                peer,
            })
            .await?;
        match reply {
            Reply::Connect(grant) => Ok(grant),
            Reply::Auth(_) => bail!("unexpected reply"),
        }
    }

    fn apply(&self, config: RunnerConfig) -> Result<()> {
        let settings = build_settings(config, self.signer.clone())?;
        self.hub
            .set_client_to_client(settings.config.client_to_client);
        *self
            .settings
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(settings);
        Ok(())
    }
}

fn build_settings(config: RunnerConfig, signer: Arc<RemoteSigner>) -> Result<Settings> {
    let tls = tls::server_config(&config, signer)?;
    let leaf = config.certificates.first().context("no certificate")?;
    let certificate_hash = openssl::sha::sha1(leaf)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    Ok(Settings {
        config,
        tls,
        certificate_hash,
    })
}

async fn serve_client(shared: Arc<Shared>, stream: TcpStream, peer: SocketAddr) -> Result<()> {
    stream.set_nodelay(true)?;
    let peer = peer.ip().to_canonical();
    let acceptor = TlsAcceptor::from(shared.settings().tls.clone());
    let mut stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await??;
    let mut buffer = Vec::with_capacity(4096);
    for _ in 0..MAX_REQUESTS {
        let request =
            tokio::time::timeout(IDLE_TIMEOUT, http::read_request(&mut stream, &mut buffer))
                .await??;
        let Some(request) = request else { break };
        debug!(%peer, method = %request.method, path = %request.path, "request");
        match (request.method.as_str(), request.path.as_str()) {
            ("CONNECT", "/CSCOSSLC/tunnel" | "CSCOSSLC/tunnel") => {
                return tunnel::run(shared, stream, buffer, request, peer).await;
            }
            ("GET" | "POST", "/" | "/auth") => {
                let mut headers = vec![
                    ("Content-Type", "text/xml; charset=utf-8".to_string()),
                    ("X-Transcend-Version", "1".to_string()),
                ];
                let body = match xml::credentials(&request.body) {
                    Some(credentials) => {
                        let Some(cookie) = shared.authenticate(credentials, peer).await? else {
                            http::respond(&mut stream, "401 Unauthorized", &[], "").await?;
                            continue;
                        };
                        let hash = &shared.settings().certificate_hash;
                        headers.push(("Set-Cookie", format!("webvpn={cookie}; Secure; HttpOnly")));
                        headers.push((
                            "Set-Cookie",
                            format!("webvpnc=bu:/&p:t&iu:1/&sh:{hash}; path=/; Secure"),
                        ));
                        xml::success()
                    }
                    None => xml::login_form(),
                };
                http::respond(&mut stream, "200 OK", &headers, &body).await?;
            }
            _ => http::respond(&mut stream, "404 Not Found", &[], "").await?,
        }
    }
    stream.shutdown().await?;
    Ok(())
}

async fn accept(shared: Arc<Shared>, listener: TcpListener) -> Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let slot = slots.clone().acquire_owned().await?;
        match listener.accept().await {
            Ok((stream, peer)) => {
                let shared = shared.clone();
                tokio::spawn(async move {
                    if let Err(error) = serve_client(shared, stream, peer).await {
                        debug!(%peer, "connection ended: {error:#}");
                    }
                    drop(slot);
                });
            }
            Err(error) => {
                warn!(%error, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

struct Inherited {
    master: Channel,
    signer: Channel,
    config: RunnerConfig,
    packets: OwnedFd,
    tcp: std::net::TcpListener,
    udp: Option<std::net::UdpSocket>,
}

fn receive_init() -> Result<Inherited> {
    let master = Channel::new(sys::inherited_fd(sys::CONTROL_FD)?);
    let signer = Channel::new(sys::inherited_fd(sys::SIGN_FD)?);
    let Some((ToRunner::Init(config), fds)) = master.recv()? else {
        bail!("expected the initial configuration");
    };
    let mut fds = fds.into_iter();
    let packets = fds.next().context("no packet socket")?;
    let tcp = std::net::TcpListener::from(fds.next().context("no TCP descriptor")?);
    let udp = fds.next().map(std::net::UdpSocket::from);
    Ok(Inherited {
        master,
        signer,
        config: *config,
        packets,
        tcp,
        udp,
    })
}

async fn serve(inherited: Inherited) -> Result<()> {
    let Inherited {
        master,
        signer,
        config,
        packets,
        tcp,
        udp,
    } = inherited;
    sys::set_nonblocking(std::os::fd::AsFd::as_fd(&packets))?;
    tcp.set_nonblocking(true)?;
    let hub = Arc::new(Hub::new(packets, config.client_to_client)?);
    let signer = Arc::new(RemoteSigner::new(signer)?);
    let settings = build_settings(config, signer.clone())?;

    // The master channel is read on a plain thread; `send` stays usable from tasks.
    let reader = master.try_clone()?;
    let (messages, mut inbox) = mpsc::channel(64);
    std::thread::spawn(move || {
        while let Ok(Some((message, _))) = reader.recv::<ToRunner>() {
            if messages.blocking_send(message).is_err() {
                break;
            }
        }
    });

    let shared = Arc::new(Shared {
        settings: RwLock::new(Arc::new(settings)),
        hub: hub.clone(),
        master,
        signer,
        requests: Mutex::default(),
        next_request: AtomicU64::new(1),
    });

    if let Some(udp) = udp {
        udp.set_nonblocking(true)?;
        sys::enable_packet_info(&udp)?;
        let udp = Arc::new(UdpSocket::from_std(udp)?);
        tokio::spawn(dtls::serve(shared.clone(), udp));
    }
    let listener = TcpListener::from_std(tcp)?;
    let mut accepting = tokio::spawn(accept(shared.clone(), listener));
    let mut reading = tokio::spawn(async move { hub.read_network().await });

    loop {
        tokio::select! {
            message = inbox.recv() => match message {
                // The master is gone.
                None => return Ok(()),
                Some(ToRunner::Auth { request, cookie }) => {
                    shared.answer(request, Reply::Auth(cookie));
                }
                Some(ToRunner::Connect { request, grant }) => {
                    shared.answer(request, Reply::Connect(grant));
                }
                Some(ToRunner::Kick { session }) => shared.hub.kick(session),
                Some(ToRunner::Update(config)) => {
                    if let Err(error) = shared.apply(*config) {
                        warn!("cannot apply the new configuration: {error:#}");
                    }
                }
                Some(ToRunner::Init(_)) => bail!("unexpected initialisation"),
            },
            result = &mut accepting => return result?,
            result = &mut reading => return result?,
        }
    }
}

/// Entry point of the `runner` subcommand.
pub fn run(uid: u32, gid: u32) -> Result<()> {
    // Threads inherit credentials, so privileges go away before the runtime starts.
    sys::drop_privileges(uid, gid)?;
    let inherited = receive_init()?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(serve(inherited))
}
