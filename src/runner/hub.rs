//! Connects tunnels with each other and with the network behind the server.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use anyhow::{Result, ensure};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, watch};

use super::cstp;
use crate::packet::source_and_destination;

pub const QUEUE: usize = 512;

/// Why a tunnel is being closed from the outside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Kicked,
    /// The client reconnected and a newer tunnel took over.
    Superseded,
}

#[derive(Clone)]
pub enum DtlsKeys {
    /// Keys exported from the TLS session (PSK-NEGOTIATE, OpenConnect).
    Psk([u8; 32]),
    /// Master secret chosen by the client (AnyConnect session resumption).
    Resume { master: [u8; 48], cipher: u16 },
}

/// One connected tunnel.
pub struct Link {
    pub session: u64,
    pub tunnel: u64,
    pub ipv4: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
    /// DTLS session ID announced to the client, with the keys for it.
    pub dtls: Option<([u8; 32], DtlsKeys)>,
    /// Ready to send CSTP frames.
    pub cstp: mpsc::Sender<Vec<u8>>,
    /// Set while DTLS is established and preferred.
    udp: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    udp_preferred: AtomicBool,
    started: Instant,
    last_seen: AtomicU64,
    pub stop: watch::Sender<Option<Stop>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Link {
    pub fn new(
        (session, tunnel): (u64, u64),
        ipv4: Ipv4Addr,
        ipv6: Option<Ipv6Addr>,
        dtls: Option<([u8; 32], DtlsKeys)>,
        cstp: mpsc::Sender<Vec<u8>>,
    ) -> Link {
        Link {
            session,
            tunnel,
            ipv4,
            ipv6,
            dtls,
            cstp,
            udp: Mutex::new(None),
            udp_preferred: AtomicBool::new(false),
            started: Instant::now(),
            last_seen: AtomicU64::new(0),
            stop: watch::Sender::new(None),
        }
    }

    pub fn owns(&self, address: IpAddr) -> bool {
        match address {
            IpAddr::V4(a) => a == self.ipv4,
            IpAddr::V6(a) => Some(a) == self.ipv6,
        }
    }

    /// Records that something arrived from the client.
    pub fn touch(&self) {
        self.last_seen
            .store(self.started.elapsed().as_secs(), Ordering::Relaxed);
    }

    pub fn idle_seconds(&self) -> u64 {
        self.started
            .elapsed()
            .as_secs()
            .saturating_sub(self.last_seen.load(Ordering::Relaxed))
    }

    pub fn attach_udp(&self, sender: mpsc::Sender<Vec<u8>>) {
        *lock(&self.udp) = Some(sender);
        self.prefer_udp(true);
    }

    pub fn detach_udp(&self, sender: &mpsc::Sender<Vec<u8>>) {
        let mut udp = lock(&self.udp);
        if udp.as_ref().is_some_and(|s| s.same_channel(sender)) {
            *udp = None;
            self.udp_preferred.store(false, Ordering::Relaxed);
        }
    }

    /// Follows the channel the client is currently sending on.
    pub fn prefer_udp(&self, udp: bool) {
        self.udp_preferred.store(udp, Ordering::Relaxed);
    }

    /// Queues a packet for the client, dropping it if the client is too slow.
    pub fn send_packet(&self, packet: &[u8]) {
        if self.udp_preferred.load(Ordering::Relaxed)
            && let Some(udp) = lock(&self.udp).as_ref()
        {
            let mut datagram = Vec::with_capacity(packet.len() + 1);
            datagram.push(cstp::DATA);
            datagram.extend_from_slice(packet);
            let _ = udp.try_send(datagram);
            return;
        }
        let _ = self.cstp.try_send(cstp::frame(cstp::DATA, packet));
    }
}

#[derive(Default)]
struct Links {
    by_session: HashMap<u64, Arc<Link>>,
    by_address: HashMap<IpAddr, Arc<Link>>,
    by_dtls_id: HashMap<[u8; 32], Arc<Link>>,
}

impl Links {
    fn remove(&mut self, link: &Arc<Link>) -> bool {
        let current = self
            .by_session
            .get(&link.session)
            .is_some_and(|l| Arc::ptr_eq(l, link));
        if current {
            self.by_session.remove(&link.session);
        }
        self.by_address.retain(|_, l| !Arc::ptr_eq(l, link));
        self.by_dtls_id.retain(|_, l| !Arc::ptr_eq(l, link));
        current
    }
}

pub struct Hub {
    links: Mutex<Links>,
    /// Socket to the master, one IP packet per datagram, in place of the TUN device.
    network: AsyncFd<OwnedFd>,
    client_to_client: AtomicBool,
}

impl Hub {
    pub fn new(network: OwnedFd, client_to_client: bool) -> Result<Hub> {
        // Deprecated for types whose descriptor can change, which `OwnedFd` cannot.
        #[allow(deprecated)]
        let network = AsyncFd::with_interest(network, Interest::READABLE)?;
        Ok(Hub {
            links: Mutex::default(),
            network,
            client_to_client: AtomicBool::new(client_to_client),
        })
    }

    pub fn set_client_to_client(&self, allowed: bool) {
        self.client_to_client.store(allowed, Ordering::Relaxed);
    }

    /// Registers a tunnel, superseding an older one of the same session.
    pub fn add(&self, link: Arc<Link>) {
        let mut links = lock(&self.links);
        if let Some(old) = links.by_session.get(&link.session).cloned() {
            old.stop.send_replace(Some(Stop::Superseded));
            links.remove(&old);
        }
        links.by_session.insert(link.session, link.clone());
        links.by_address.insert(link.ipv4.into(), link.clone());
        if let Some(ipv6) = link.ipv6 {
            links.by_address.insert(ipv6.into(), link.clone());
        }
        if let Some((id, _)) = &link.dtls {
            links.by_dtls_id.insert(*id, link.clone());
        }
    }

    /// Returns whether this was still the session's tunnel.
    pub fn remove(&self, link: &Arc<Link>) -> bool {
        lock(&self.links).remove(link)
    }

    pub fn kick(&self, session: u64) {
        let mut links = lock(&self.links);
        if let Some(link) = links.by_session.get(&session).cloned() {
            link.stop.send_replace(Some(Stop::Kicked));
            links.remove(&link);
        }
    }

    pub fn find_dtls(&self, id: &[u8; 32]) -> Option<Arc<Link>> {
        lock(&self.links).by_dtls_id.get(id).cloned()
    }

    /// Handles a packet sent by a client.
    pub fn client_packet(&self, link: &Link, packet: &[u8]) {
        let Some((source, destination)) = source_and_destination(packet) else {
            return;
        };
        if !link.owns(source) {
            return;
        }
        let peer = lock(&self.links).by_address.get(&destination).cloned();
        match peer {
            Some(peer) => {
                if self.client_to_client.load(Ordering::Relaxed) {
                    peer.send_packet(packet);
                }
            }
            // Dropping a packet on a full queue is ordinary congestion.
            None => {
                let _ = nix::unistd::write(self.network.get_ref(), packet);
            }
        }
    }

    /// Delivers packets from the network to their tunnels.
    pub async fn read_network(&self) -> Result<()> {
        let mut buffer = vec![0u8; 65536];
        loop {
            let mut ready = self.network.readable().await?;
            let read = ready.try_io(|fd| {
                nix::unistd::read(fd.get_ref(), &mut buffer).map_err(std::io::Error::from)
            });
            let Ok(length) = read else { continue };
            let length = length?;
            ensure!(length != 0, "the master closed the packet socket");
            let packet = &buffer[..length];
            if let Some((_, destination)) = source_and_destination(packet) {
                let link = lock(&self.links).by_address.get(&destination).cloned();
                if let Some(link) = link {
                    link.send_packet(packet);
                }
            }
        }
    }
}
