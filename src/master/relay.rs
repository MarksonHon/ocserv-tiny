//! Moves packets between the TUN device and the runner. The runner never gets
//! the device itself, so it can only send from addresses of connected clients.

use std::collections::HashSet;
use std::net::IpAddr;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::sync::{Arc, PoisonError, RwLock};
use std::thread::JoinHandle;

use anyhow::{Context, Result};
use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::socket::{MsgFlags, Shutdown, recv, send, setsockopt, shutdown, sockopt};
use tracing::warn;
use tun_rs::SyncDevice;

use crate::packet::source_and_destination;
use crate::sys;

const SOCKET_BUFFER: usize = 4 * 1024 * 1024;
/// Packets moved in one direction before the other one gets a turn.
const BURST: usize = 64;

/// Addresses the runner may currently send from.
pub type Sources = Arc<RwLock<HashSet<IpAddr>>>;

fn permits(sources: &HashSet<IpAddr>, packet: &[u8]) -> bool {
    source_and_destination(packet).is_some_and(|(source, _)| sources.contains(&source))
}

/// The thread serving one runner. Dropping it stops the thread.
pub struct Relay {
    socket: Arc<OwnedFd>,
    thread: Option<JoinHandle<()>>,
}

impl Relay {
    /// Returns the relay and the socket the runner exchanges packets on.
    /// `tun` must be non-blocking.
    pub fn start(tun: Arc<SyncDevice>, sources: Sources) -> Result<(Relay, OwnedFd)> {
        let (socket, runner) = sys::seqpacket_pair()?;
        for end in [&socket, &runner] {
            // Forcing needs privileges that a container may not have; without
            // them the kernel caps the size at net.core.wmem_max.
            setsockopt(end, sockopt::SndBufForce, &SOCKET_BUFFER)
                .or_else(|_| setsockopt(end, sockopt::SndBuf, &SOCKET_BUFFER))
                .context("cannot size the packet socket")?;
        }
        let socket = Arc::new(socket);
        let own = socket.clone();
        let thread = std::thread::Builder::new()
            .name("relay".into())
            .spawn(move || {
                if let Err(error) = relay(&tun, &own, &sources) {
                    warn!(%error, "packet relay failed");
                }
                // The runner notices and exits, which gets it restarted.
                let _ = shutdown(own.as_raw_fd(), Shutdown::Both);
            })?;
        let relay = Relay {
            socket,
            thread: Some(thread),
        };
        Ok((relay, runner))
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = shutdown(self.socket.as_raw_fd(), Shutdown::Both);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn relay(tun: &SyncDevice, socket: &OwnedFd, sources: &Sources) -> Result<()> {
    let device = sys::borrow_device(tun);
    let mut buffer = vec![0u8; 65536];
    loop {
        let mut fds = [
            PollFd::new(device, PollFlags::POLLIN),
            PollFd::new(socket.as_fd(), PollFlags::POLLIN),
        ];
        match poll(&mut fds, PollTimeout::NONE) {
            Err(Errno::EINTR) => continue,
            other => other?,
        };
        let ready = |fd: &PollFd| fd.revents().is_some_and(|e| !e.is_empty());
        let (from_tun, from_runner) = (ready(&fds[0]), ready(&fds[1]));

        if from_runner {
            let allowed = sources.read().unwrap_or_else(PoisonError::into_inner);
            for _ in 0..BURST {
                match recv(socket.as_raw_fd(), &mut buffer, MsgFlags::MSG_DONTWAIT) {
                    // The runner is gone.
                    Ok(0) => return Ok(()),
                    Ok(length) => {
                        let packet = &buffer[..length];
                        if permits(&allowed, packet) {
                            // The device queue dropping a packet is ordinary congestion.
                            let _ = tun.send(packet);
                        }
                    }
                    Err(Errno::EAGAIN) => break,
                    Err(error) => return Err(error.into()),
                }
            }
        }
        if from_tun {
            for _ in 0..BURST {
                match tun.recv(&mut buffer) {
                    Ok(length) => {
                        // Dropped when the runner is too slow, or gone.
                        let flags = MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL;
                        let _ = send(socket.as_raw_fd(), &buffer[..length], flags);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(error).context("cannot read the TUN device"),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_connected_clients_can_be_impersonated() {
        let sources = HashSet::from(["10.10.0.2".parse().unwrap()]);
        let packet = |source: [u8; 4]| {
            let mut p = [0u8; 20];
            p[0] = 0x45;
            p[12..16].copy_from_slice(&source);
            p
        };
        assert!(permits(&sources, &packet([10, 10, 0, 2])));
        assert!(!permits(&sources, &packet([10, 10, 0, 3])));
        assert!(!permits(&sources, &packet([10, 10, 0, 2])[..15]));
    }
}
