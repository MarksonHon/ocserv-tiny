//! The little that is needed to know about an IP packet.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Source and destination of a raw IPv4 or IPv6 packet.
pub fn source_and_destination(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match packet.first()? >> 4 {
        4 => {
            let at = |i: usize| <[u8; 4]>::try_from(packet.get(i..i + 4)?).ok();
            Some((
                Ipv4Addr::from(at(12)?).into(),
                Ipv4Addr::from(at(16)?).into(),
            ))
        }
        6 => {
            let at = |i: usize| <[u8; 16]>::try_from(packet.get(i..i + 16)?).ok();
            Some((
                Ipv6Addr::from(at(8)?).into(),
                Ipv6Addr::from(at(24)?).into(),
            ))
        }
        _ => None,
    }
}
