//! Messages between the privileged master and the unprivileged runner.
//!
//! Each message is one SEQPACKET datagram. The master treats everything it receives
//! as untrusted input.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use anyhow::{Result, bail};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::sys;

pub const MAX_MESSAGE: usize = 128 * 1024;
pub const MAX_USERNAME: usize = 128;
pub const MAX_PASSWORD: usize = 1024;

#[derive(Debug, Serialize, Deserialize)]
pub enum ToMaster {
    Auth {
        request: u64,
        username: String,
        password: String,
        peer: IpAddr,
    },
    Connect {
        request: u64,
        cookie: String,
        peer: IpAddr,
    },
    /// The tunnel of a session closed. `logout` also invalidates the cookie.
    Disconnected {
        session: u64,
        tunnel: u64,
        logout: bool,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ToRunner {
    /// Sent once, together with the packet, TCP and (optionally) UDP sockets.
    Init(Box<RunnerConfig>),
    Update(Box<RunnerConfig>),
    Auth {
        request: u64,
        /// `None` when the credentials were rejected.
        cookie: Option<String>,
    },
    Connect {
        request: u64,
        grant: Option<Box<Grant>>,
    },
    Kick {
        session: u64,
    },
}

/// Everything the runner is allowed to know about the server configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerConfig {
    /// DER encoded certificate chain, leaf first.
    pub certificates: Vec<Vec<u8>>,
    /// TLS signature schemes the master can produce with the private key.
    pub signature_schemes: Vec<u16>,
    pub signature_algorithm: u8,
    pub udp_port: u16,
    pub mtu: u16,
    pub dpd_seconds: u32,
    pub keepalive_seconds: u32,
    pub rekey_seconds: u32,
    pub default_domain: String,
    pub client_to_client: bool,
    pub ipv4_gateway: Ipv4Addr,
    pub ipv4_prefix: u8,
    pub ipv6_gateway: Option<Ipv6Addr>,
    pub ipv6_prefix: u8,
}

/// What a session is entitled to once its cookie has been accepted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Grant {
    pub session: u64,
    /// Distinguishes the tunnels a session has had, newest highest.
    pub tunnel: u64,
    pub ipv4: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub dns: Vec<IpAddr>,
    pub split_dns: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SignRequest {
    pub id: u64,
    pub scheme: u16,
    pub message: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SignReply {
    pub id: u64,
    pub signature: Option<Vec<u8>>,
}

pub struct Channel(OwnedFd);

impl Channel {
    pub fn new(fd: OwnedFd) -> Channel {
        Channel(fd)
    }

    pub fn try_clone(&self) -> Result<Channel> {
        Ok(Channel(self.0.try_clone()?))
    }

    pub fn send<T: Serialize>(&self, message: &T) -> Result<()> {
        self.send_fds(message, &[])
    }

    pub fn send_fds<T: Serialize>(&self, message: &T, fds: &[RawFd]) -> Result<()> {
        let data = zeroize::Zeroizing::new(postcard::to_stdvec(message)?);
        if data.len() > MAX_MESSAGE {
            bail!("IPC message too large");
        }
        sys::send_with_fds(self.0.as_raw_fd(), &data, fds)
    }

    /// Returns `None` once the peer has closed the channel.
    pub fn recv<T: DeserializeOwned>(&self) -> Result<Option<(T, Vec<OwnedFd>)>> {
        let mut buffer = zeroize::Zeroizing::new(vec![0u8; MAX_MESSAGE]);
        let (length, fds) = sys::recv_with_fds(self.0.as_raw_fd(), &mut buffer)?;
        if length == 0 {
            return Ok(None);
        }
        Ok(Some((postcard::from_bytes(&buffer[..length])?, fds)))
    }

    pub fn set_receive_timeout(&self, seconds: i64) -> Result<()> {
        use nix::sys::socket::{setsockopt, sockopt::ReceiveTimeout};
        use nix::sys::time::{TimeVal, TimeValLike};
        setsockopt(&self.0, ReceiveTimeout, &TimeVal::seconds(seconds))?;
        Ok(())
    }
}
