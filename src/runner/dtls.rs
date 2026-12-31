//! One UDP socket carrying the DTLS channels of all tunnels.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use openssl::ssl::{ErrorCode, SslStream};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use super::hub::{Link, QUEUE};
use super::ossl::{self, Context};
use super::{Shared, cstp};
use crate::sys::{self, LocalAddress};

const MAX_PEERS: usize = 8192;
const HANDSHAKE_LIMIT: Duration = Duration::from_secs(30);

/// Presents one peer of the shared socket as a stream to OpenSSL.
struct Pipe {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    local: Option<LocalAddress>,
    incoming: Option<Vec<u8>>,
}

impl Read for Pipe {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let datagram = self.incoming.take().ok_or(std::io::ErrorKind::WouldBlock)?;
        let length = datagram.len().min(buffer.len());
        buffer[..length].copy_from_slice(&datagram[..length]);
        Ok(length)
    }
}

impl Write for Pipe {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        // A full socket buffer is packet loss, which DTLS tolerates.
        let _ = self.socket.try_io(Interest::WRITABLE, || {
            sys::send_datagram(self.socket.as_raw_fd(), buffer, self.peer, self.local)
        });
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Returns the random and the 32 byte session ID of an initial ClientHello.
fn client_hello(datagram: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    let handshake = datagram.first() == Some(&22) && datagram.get(3..5) == Some(&[0, 0]);
    if !handshake || datagram.get(13) != Some(&1) || datagram.get(59) != Some(&32) {
        return None;
    }
    Some((
        datagram.get(27..59)?.try_into().ok()?,
        datagram.get(60..92)?.try_into().ok()?,
    ))
}

struct Task {
    random: [u8; 32],
    number: u64,
    datagrams: mpsc::Sender<Vec<u8>>,
}

struct Connection {
    stream: SslStream<Pipe>,
    link: Arc<Link>,
    established: bool,
    received: Instant,
    sent: Instant,
    outgoing: mpsc::Sender<Vec<u8>>,
}

impl Connection {
    fn send(&mut self, datagram: &[u8]) {
        if let Err(error) = self.stream.ssl_write(datagram) {
            debug!(%error, "DTLS write failed");
        }
        self.sent = Instant::now();
    }

    fn receive(&mut self, shared: &Shared, datagram: Vec<u8>, buffer: &mut [u8]) -> Result<()> {
        self.stream.get_mut().incoming = Some(datagram);
        if !self.established {
            match self.stream.accept() {
                Ok(()) => {
                    self.established = true;
                    self.received = Instant::now();
                    self.link.attach_udp(self.outgoing.clone());
                    info!(session = self.link.session, "DTLS established");
                }
                Err(error) if error.code() == ErrorCode::WANT_READ => return Ok(()),
                Err(error) => bail!("DTLS handshake failed: {error}"),
            }
        }
        loop {
            let length = match self.stream.ssl_read(buffer) {
                Ok(length) => length,
                Err(error) if error.code() == ErrorCode::WANT_READ => return Ok(()),
                Err(error) => bail!("DTLS closed: {error}"),
            };
            let Some((&kind, payload)) = buffer[..length].split_first() else {
                continue;
            };
            self.received = Instant::now();
            self.link.touch();
            match kind {
                cstp::DATA => {
                    self.link.prefer_udp(true);
                    shared.hub.client_packet(&self.link, payload);
                }
                // The payload is echoed because clients probe the path MTU this way.
                cstp::DPD_REQUEST => {
                    let mut reply = buffer[..length].to_vec();
                    reply[0] = cstp::DPD_RESPONSE;
                    self.send(&reply);
                }
                cstp::DISCONNECT => bail!("closed by the client"),
                _ => {}
            }
        }
    }

    /// Periodic retransmission, keepalive and dead peer detection.
    fn tick(&mut self, dpd: Duration, keepalive: Duration, started: Instant) -> Result<()> {
        if !self.established {
            if started.elapsed() > HANDSHAKE_LIMIT {
                bail!("DTLS handshake timed out");
            }
            return ossl::handle_timeout(self.stream.ssl());
        }
        let idle = self.received.elapsed();
        if idle > dpd * 3 {
            bail!("DTLS peer is gone");
        }
        if idle > dpd {
            if self.sent.elapsed() > dpd / 3 {
                self.send(&[cstp::DPD_REQUEST]);
            }
        } else if self.sent.elapsed() > keepalive {
            self.send(&[cstp::KEEPALIVE]);
        }
        Ok(())
    }
}

async fn run_connection(
    shared: Arc<Shared>,
    mut connection: Connection,
    mut incoming: mpsc::Receiver<Vec<u8>>,
    mut outgoing: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let settings = shared.settings();
    let dpd = Duration::from_secs(settings.config.dpd_seconds.into());
    let keepalive = Duration::from_secs(settings.config.keepalive_seconds.into());
    let started = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    let mut stop = connection.link.stop.subscribe();
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        tokio::select! {
            datagram = incoming.recv() => {
                let Some(datagram) = datagram else { return Ok(()) };
                connection.receive(&shared, datagram, &mut buffer)?;
            }
            Some(datagram) = outgoing.recv() => connection.send(&datagram),
            _ = tick.tick() => connection.tick(dpd, keepalive, started)?,
            _ = async { let _ = stop.wait_for(Option::is_some).await; } => return Ok(()),
        }
    }
}

struct Server {
    shared: Arc<Shared>,
    socket: Arc<UdpSocket>,
    context: Context,
    peers: HashMap<SocketAddr, Task>,
    finished: mpsc::UnboundedSender<(SocketAddr, u64)>,
    next: u64,
}

impl Server {
    fn start(
        &mut self,
        (peer, local): (SocketAddr, Option<LocalAddress>),
        random: [u8; 32],
        id: [u8; 32],
    ) -> Result<()> {
        // Only tunnels that exist get an answer, which rules out amplification.
        let Some(link) = self.shared.hub.find_dtls(&id) else {
            return Ok(());
        };
        let Some((_, keys)) = &link.dtls else {
            return Ok(());
        };
        if self.peers.len() >= MAX_PEERS && !self.peers.contains_key(&peer) {
            return Ok(());
        }
        let mtu = u32::from(self.shared.settings().config.mtu) + 64;
        let ssl = self.context.accept_state(id, keys.clone(), mtu)?;
        let pipe = Pipe {
            socket: self.socket.clone(),
            peer,
            local,
            incoming: None,
        };
        let (datagrams, incoming) = mpsc::channel(QUEUE);
        let (sender, outgoing) = mpsc::channel(QUEUE);
        let connection = Connection {
            stream: SslStream::new(ssl, pipe)?,
            link: link.clone(),
            established: false,
            received: Instant::now(),
            sent: Instant::now(),
            outgoing: sender.clone(),
        };
        self.next += 1;
        let number = self.next;
        let task = Task {
            random,
            number,
            datagrams,
        };
        self.peers.insert(peer, task);
        let (shared, finished) = (self.shared.clone(), self.finished.clone());
        tokio::spawn(async move {
            if let Err(error) = run_connection(shared, connection, incoming, outgoing).await {
                debug!(%peer, "{error:#}");
            }
            link.detach_udp(&sender);
            let _ = finished.send((peer, number));
        });
        Ok(())
    }

    fn dispatch(
        &mut self,
        peer: SocketAddr,
        local: Option<LocalAddress>,
        datagram: &[u8],
    ) -> Result<()> {
        if let Some((random, id)) = client_hello(datagram)
            && self.peers.get(&peer).is_none_or(|t| t.random != random)
        {
            self.start((peer, local), random, id)?;
        }
        if let Some(task) = self.peers.get(&peer) {
            let _ = task.datagrams.try_send(datagram.to_vec());
        }
        Ok(())
    }
}

pub async fn serve(shared: Arc<Shared>, socket: Arc<UdpSocket>) {
    let context = match Context::new() {
        Ok(context) => context,
        Err(error) => {
            warn!("DTLS is unavailable: {error:#}");
            return;
        }
    };
    let (finished, mut done) = mpsc::unbounded_channel();
    let mut server = Server {
        shared,
        socket: socket.clone(),
        context,
        peers: HashMap::new(),
        finished,
        next: 0,
    };
    let mut buffer = vec![0u8; 65536];
    loop {
        tokio::select! {
            received = socket.async_io(Interest::READABLE, || {
                sys::receive_datagram(socket.as_raw_fd(), &mut buffer)
            }) => match received {
                Ok((length, peer, local)) => {
                    if let Err(error) = server.dispatch(peer, local, &buffer[..length]) {
                        warn!("DTLS: {error:#}");
                    }
                }
                Err(error) => {
                    debug!(%error, "UDP receive failed");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            },
            Some((peer, number)) = done.recv() => {
                if server.peers.get(&peer).is_some_and(|t| t.number == number) {
                    server.peers.remove(&peer);
                }
            }
        }
    }
}
