//! Thin wrappers around the Linux calls that need `unsafe` or are privilege related.

use std::io::{IoSlice, IoSliceMut};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::Command;

use anyhow::{Context, Result, bail};
use nix::sys::socket::{
    AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockType,
    SockaddrStorage, recvmsg, sendmsg, socketpair,
};
use nix::unistd::{Gid, Uid};

/// Descriptor numbers the runner finds its two channels on.
pub const CONTROL_FD: RawFd = 3;
pub const SIGN_FD: RawFd = 4;

const MAX_FDS: usize = 4;

pub fn seqpacket_pair() -> Result<(OwnedFd, OwnedFd)> {
    Ok(socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )?)
}

pub fn send_with_fds(socket: RawFd, data: &[u8], fds: &[RawFd]) -> Result<()> {
    let iov = [IoSlice::new(data)];
    let rights = [ControlMessage::ScmRights(fds)];
    let control: &[ControlMessage] = if fds.is_empty() { &[] } else { &rights };
    sendmsg::<()>(socket, &iov, control, MsgFlags::MSG_NOSIGNAL, None)?;
    Ok(())
}

/// Receives one datagram. A zero length result means the peer is gone.
pub fn recv_with_fds(socket: RawFd, buffer: &mut [u8]) -> Result<(usize, Vec<OwnedFd>)> {
    let mut space = nix::cmsg_space!([RawFd; MAX_FDS]);
    let mut iov = [IoSliceMut::new(buffer)];
    let message = loop {
        match recvmsg::<()>(
            socket,
            &mut iov,
            Some(&mut space),
            MsgFlags::MSG_CMSG_CLOEXEC,
        ) {
            Err(nix::errno::Errno::EINTR) => continue,
            other => break other?,
        }
    };
    let mut fds = Vec::new();
    for control in message.cmsgs()? {
        if let ControlMessageOwned::ScmRights(received) = control {
            // SAFETY: the kernel just installed these descriptors for us.
            fds.extend(
                received
                    .into_iter()
                    .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) }),
            );
        }
    }
    if message
        .flags
        .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC)
    {
        bail!("truncated IPC message");
    }
    Ok((message.bytes, fds))
}

pub fn borrow_device(device: &tun_rs::SyncDevice) -> BorrowedFd<'_> {
    // SAFETY: the descriptor stays open for as long as the device is borrowed.
    unsafe { BorrowedFd::borrow_raw(device.as_raw_fd()) }
}

/// Takes ownership of a descriptor inherited from the parent process.
///
/// Must be called at most once per descriptor number.
pub fn inherited_fd(fd: RawFd) -> Result<OwnedFd> {
    // SAFETY: fcntl on an arbitrary number is harmless; it only checks validity.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        bail!("descriptor {fd} was not inherited; `runner` is started by `serve` only");
    }
    // SAFETY: the descriptor is open and nothing else in this process owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Spawns `command` with `control` and `sign` placed on the well known numbers.
/// Every other descriptor above them is closed on exec.
pub fn spawn_with_channels(
    mut command: Command,
    control: &OwnedFd,
    sign: &OwnedFd,
) -> Result<std::process::Child> {
    let (control, sign) = (control.as_raw_fd(), sign.as_raw_fd());
    let arrange = move || {
        // SAFETY: only async-signal-safe system calls between fork and exec.
        unsafe {
            let a = libc::fcntl(control, libc::F_DUPFD_CLOEXEC, 10);
            let b = libc::fcntl(sign, libc::F_DUPFD_CLOEXEC, 10);
            if a < 0 || b < 0 || libc::dup2(a, CONTROL_FD) < 0 || libc::dup2(b, SIGN_FD) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let first = (SIGN_FD + 1) as libc::c_uint;
            let flags = libc::CLOSE_RANGE_CLOEXEC as libc::c_uint;
            if libc::syscall(libc::SYS_close_range, first, libc::c_uint::MAX, flags) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    };
    // SAFETY: `arrange` does not allocate or take locks.
    unsafe { command.pre_exec(arrange) };
    command.spawn().context("cannot start the runner process")
}

/// Irreversibly gives up root. Must run before any thread is created.
pub fn drop_privileges(uid: u32, gid: u32) -> Result<()> {
    let (uid, gid) = (Uid::from_raw(uid), Gid::from_raw(gid));
    if uid.is_root() {
        bail!("refusing to run the network process as root");
    }
    nix::unistd::setgroups(&[]).context("setgroups")?;
    nix::unistd::setresgid(gid, gid, gid).context("setresgid")?;
    nix::unistd::setresuid(uid, uid, uid).context("setresuid")?;
    nix::sys::prctl::set_no_new_privs().context("no_new_privs")?;
    nix::sys::prctl::set_dumpable(false).context("set_dumpable")?;
    if nix::unistd::setuid(Uid::from_raw(0)).is_ok() {
        bail!("privileges could be regained");
    }
    Ok(())
}

pub fn set_nonblocking(fd: BorrowedFd<'_>) -> Result<()> {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    let flags = OFlag::from_bits_retain(fcntl(fd, FcntlArg::F_GETFL)?);
    fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    Ok(())
}

/// The local address a datagram arrived on, so that replies can leave from it.
/// Without this a wildcard socket on a multi-homed host answers from whatever
/// address routing picks, and the client ignores the reply.
#[derive(Debug, Clone, Copy)]
pub enum LocalAddress {
    V4(libc::in_pktinfo),
    V6(libc::in6_pktinfo),
}

pub fn enable_packet_info(socket: &std::net::UdpSocket) -> Result<()> {
    use nix::sys::socket::{setsockopt, sockopt};
    if socket.local_addr()?.is_ipv4() {
        setsockopt(socket, sockopt::Ipv4PacketInfo, &true)?;
    } else {
        setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true)?;
    }
    Ok(())
}

pub fn receive_datagram(
    socket: RawFd,
    buffer: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, Option<LocalAddress>)> {
    let mut space = nix::cmsg_space!(libc::in6_pktinfo);
    let mut iov = [IoSliceMut::new(buffer)];
    let message =
        recvmsg::<SockaddrStorage>(socket, &mut iov, Some(&mut space), MsgFlags::MSG_DONTWAIT)?;
    let peer = message.address.and_then(|a| {
        a.as_sockaddr_in()
            .map(|v4| SocketAddr::V4((*v4).into()))
            .or_else(|| a.as_sockaddr_in6().map(|v6| SocketAddr::V6((*v6).into())))
    });
    let local = message.cmsgs()?.find_map(|c| match c {
        ControlMessageOwned::Ipv4PacketInfo(info) => Some(LocalAddress::V4(info)),
        ControlMessageOwned::Ipv6PacketInfo(info) => Some(LocalAddress::V6(info)),
        _ => None,
    });
    let peer = peer.ok_or(std::io::ErrorKind::InvalidData)?;
    Ok((message.bytes, peer, local))
}

pub fn send_datagram(
    socket: RawFd,
    data: &[u8],
    peer: SocketAddr,
    local: Option<LocalAddress>,
) -> std::io::Result<()> {
    let iov = [IoSlice::new(data)];
    let peer = SockaddrStorage::from(peer);
    let (v4, v6);
    let control = match local {
        Some(LocalAddress::V4(mut info)) => {
            // Choose the source address but leave the interface to routing.
            info.ipi_spec_dst = info.ipi_addr;
            info.ipi_ifindex = 0;
            v4 = info;
            vec![ControlMessage::Ipv4PacketInfo(&v4)]
        }
        Some(LocalAddress::V6(info)) => {
            v6 = info;
            vec![ControlMessage::Ipv6PacketInfo(&v6)]
        }
        None => Vec::new(),
    };
    sendmsg(socket, &iov, &control, MsgFlags::MSG_DONTWAIT, Some(&peer))?;
    Ok(())
}
