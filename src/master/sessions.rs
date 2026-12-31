//! Login sessions and tunnel address assignment.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use crate::db::{Settings, User};

/// Cookies that were issued but never used for a tunnel, per user.
const MAX_PENDING_PER_USER: usize = 16;

pub struct Session {
    pub id: u64,
    /// The account as it was at login; a change invalidates the session.
    pub user: User,
    pub cookie: String,
    pub ipv4: Option<Ipv4Addr>,
    pub peer: IpAddr,
    pub connected: bool,
    /// Counts the tunnels granted, to ignore news about replaced ones.
    tunnel: u64,
    pub created: Instant,
    expires: Option<Instant>,
}

#[derive(Default)]
pub struct Sessions {
    next_id: u64,
    by_id: HashMap<u64, Session>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    UnknownSession,
    TooManySessions,
    PoolExhausted,
    AddressOutsidePool,
}

pub struct Assignment {
    pub session: u64,
    pub tunnel: u64,
    pub ipv4: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
    /// Sessions that had to make room and must be disconnected.
    pub evicted: Vec<u64>,
}

/// The IPv6 address mirrors the host part of the IPv4 one.
pub(super) fn mirror(settings: &Settings, ipv4: Ipv4Addr) -> Option<Ipv6Addr> {
    let offset = u32::from(ipv4) - u32::from(settings.ipv4_pool.network());
    settings
        .ipv6_pool
        .map(|pool| Ipv6Addr::from(u128::from(pool.network()) + u128::from(offset)))
}

impl Sessions {
    pub fn create(
        &mut self,
        user: User,
        cookie: String,
        peer: IpAddr,
        timeout: Duration,
        now: Instant,
    ) {
        let mut pending: Vec<(Instant, u64)> = self
            .by_id
            .values()
            .filter(|s| s.user.id == user.id && s.ipv4.is_none())
            .map(|s| (s.created, s.id))
            .collect();
        pending.sort_unstable();
        while pending.len() >= MAX_PENDING_PER_USER {
            self.by_id.remove(&pending.remove(0).1);
        }
        self.next_id += 1;
        let session = Session {
            id: self.next_id,
            user,
            cookie,
            ipv4: None,
            peer,
            connected: false,
            tunnel: 0,
            created: now,
            expires: Some(now + timeout),
        };
        self.by_id.insert(session.id, session);
    }

    /// Accepts a cookie and makes sure the session has an address.
    pub fn connect(
        &mut self,
        cookie: &str,
        peer: IpAddr,
        settings: &Settings,
        static_addresses: &HashSet<Ipv4Addr>,
    ) -> Result<Assignment, Refused> {
        let id = self
            .by_id
            .values()
            .find(|s| {
                s.cookie.len() == cookie.len()
                    && openssl::memcmp::eq(s.cookie.as_bytes(), cookie.as_bytes())
            })
            .map(|s| s.id)
            .ok_or(Refused::UnknownSession)?;
        let mut evicted = Vec::new();
        if self.by_id[&id].ipv4.is_none() {
            let ipv4 = self.assign(id, settings, static_addresses, &mut evicted)?;
            self.by_id.get_mut(&id).ok_or(Refused::UnknownSession)?.ipv4 = Some(ipv4);
        }
        let session = self.by_id.get_mut(&id).ok_or(Refused::UnknownSession)?;
        session.connected = true;
        session.expires = None;
        session.peer = peer;
        session.tunnel += 1;
        let tunnel = session.tunnel;
        let ipv4 = session.ipv4.ok_or(Refused::PoolExhausted)?;
        Ok(Assignment {
            session: id,
            tunnel,
            ipv4,
            ipv6: mirror(settings, ipv4),
            evicted,
        })
    }

    fn assign(
        &mut self,
        id: u64,
        settings: &Settings,
        static_addresses: &HashSet<Ipv4Addr>,
        evicted: &mut Vec<u64>,
    ) -> Result<Ipv4Addr, Refused> {
        let user = self.by_id[&id].user.clone();
        // The pool may have changed since the address was chosen.
        if user
            .static_ipv4
            .is_some_and(|a| !settings.is_client_address(a))
        {
            return Err(Refused::AddressOutsidePool);
        }
        if let Some(address) = user.static_ipv4 {
            // The newest login owns a static address.
            evicted.extend(
                self.by_id
                    .values()
                    .filter(|s| s.ipv4 == Some(address))
                    .map(|s| s.id),
            );
            for old in evicted.iter() {
                self.by_id.remove(old);
            }
        }

        let limit = settings.max_sessions_per_user as usize;
        let mut own: Vec<(bool, Instant, u64)> = self
            .by_id
            .values()
            .filter(|s| s.user.id == user.id && s.ipv4.is_some())
            .map(|s| (s.connected, s.created, s.id))
            .collect();
        // Disconnected sessions first, oldest first.
        own.sort_unstable();
        while limit > 0 && own.len() >= limit {
            let (connected, _, old) = own.remove(0);
            if connected {
                return Err(Refused::TooManySessions);
            }
            self.by_id.remove(&old);
            evicted.push(old);
        }
        let used: HashSet<Ipv4Addr> = self.by_id.values().filter_map(|s| s.ipv4).collect();
        if used.len() >= settings.max_clients as usize {
            return Err(Refused::TooManySessions);
        }
        if let Some(address) = user.static_ipv4 {
            return Ok(address);
        }

        let first = u32::from(settings.ipv4_gateway()) + 1;
        let end = u32::from(settings.ipv4_pool.broadcast());
        (first..end)
            .map(Ipv4Addr::from)
            .find(|a| !used.contains(a) && !static_addresses.contains(a))
            .ok_or(Refused::PoolExhausted)
    }

    /// The tunnel of a session went away.
    pub fn disconnected(
        &mut self,
        id: u64,
        tunnel: u64,
        logout: bool,
        timeout: Duration,
        now: Instant,
    ) {
        if logout {
            self.by_id.remove(&id);
        } else if let Some(session) = self.by_id.get_mut(&id)
            && session.tunnel == tunnel
        {
            session.connected = false;
            session.expires = Some(now + timeout);
        }
    }

    /// Used when the runner died: every tunnel is gone but cookies stay valid.
    pub fn disconnect_all(&mut self, timeout: Duration, now: Instant) {
        for session in self.by_id.values_mut().filter(|s| s.connected) {
            session.connected = false;
            session.expires = Some(now + timeout);
        }
    }

    pub fn expire(&mut self, now: Instant) {
        self.by_id
            .retain(|_, s| s.expires.is_none_or(|deadline| deadline > now));
    }

    pub fn remove(&mut self, id: u64) -> bool {
        self.by_id.remove(&id).is_some()
    }

    pub fn clear(&mut self) {
        self.by_id.clear();
    }

    pub fn iter(&self) -> impl Iterator<Item = &Session> {
        self.by_id.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(60);

    fn user(id: i64, static_ipv4: Option<&str>) -> User {
        User {
            id,
            username: format!("u{id}"),
            password_hash: "x".into(),
            enabled: true,
            group_id: None,
            static_ipv4: static_ipv4.map(|a| a.parse().unwrap()),
        }
    }

    fn login(
        sessions: &mut Sessions,
        user: User,
        cookie: &str,
        settings: &Settings,
        reserved: &HashSet<Ipv4Addr>,
    ) -> Result<Assignment, Refused> {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        sessions.create(user, cookie.into(), peer, TIMEOUT, Instant::now());
        sessions.connect(cookie, peer, settings, reserved)
    }

    #[test]
    fn skips_reserved_addresses_and_mirrors_ipv6() {
        let mut settings = Settings::default();
        settings.set("ipv6_pool", "fd00::/64").unwrap();
        let reserved = HashSet::from(["10.10.0.2".parse().unwrap()]);
        let mut sessions = Sessions::default();
        let got = login(&mut sessions, user(1, None), "a", &settings, &reserved).unwrap();
        assert_eq!(got.ipv4, "10.10.0.3".parse::<Ipv4Addr>().unwrap());
        assert_eq!(got.ipv6, Some("fd00::3".parse().unwrap()));
        let fixed = login(
            &mut sessions,
            user(2, Some("10.10.0.2")),
            "b",
            &settings,
            &reserved,
        )
        .unwrap();
        assert_eq!(fixed.ipv4, "10.10.0.2".parse::<Ipv4Addr>().unwrap());
    }

    #[test]
    fn per_user_limit_evicts_only_disconnected_sessions() {
        let mut settings = Settings::default();
        settings.set("max_sessions_per_user", "1").unwrap();
        let none = HashSet::new();
        let mut sessions = Sessions::default();
        let first = login(&mut sessions, user(1, None), "a", &settings, &none).unwrap();
        let second = login(&mut sessions, user(1, None), "b", &settings, &none);
        assert_eq!(second.err(), Some(Refused::TooManySessions));

        sessions.disconnected(first.session, first.tunnel, false, TIMEOUT, Instant::now());
        let third = login(&mut sessions, user(1, None), "c", &settings, &none).unwrap();
        assert_eq!(third.evicted, [first.session]);
    }

    #[test]
    fn a_replaced_tunnel_does_not_disconnect_the_session() {
        let settings = Settings::default();
        let none = HashSet::new();
        let mut sessions = Sessions::default();
        let old = login(&mut sessions, user(1, None), "a", &settings, &none).unwrap();
        let peer = "192.0.2.1".parse().unwrap();
        sessions.connect("a", peer, &settings, &none).unwrap();
        sessions.disconnected(old.session, old.tunnel, false, TIMEOUT, Instant::now());
        assert!(sessions.iter().all(|s| s.connected));
    }

    #[test]
    fn a_static_address_outside_the_pool_is_refused() {
        let settings = Settings::default();
        let mut sessions = Sessions::default();
        let outside = user(1, Some("10.9.0.5"));
        let got = login(&mut sessions, outside, "a", &settings, &HashSet::new());
        assert_eq!(got.err(), Some(Refused::AddressOutsidePool));
    }

    #[test]
    fn disconnected_sessions_expire_and_logout_is_immediate() {
        let settings = Settings::default();
        let none = HashSet::new();
        let mut sessions = Sessions::default();
        let a = login(&mut sessions, user(1, None), "a", &settings, &none).unwrap();
        let b = login(&mut sessions, user(2, None), "b", &settings, &none).unwrap();
        let now = Instant::now();
        sessions.disconnected(a.session, a.tunnel, false, TIMEOUT, now);
        sessions.disconnected(b.session, b.tunnel, true, TIMEOUT, now);
        assert_eq!(sessions.iter().count(), 1);
        sessions.expire(now + TIMEOUT * 2);
        assert_eq!(sessions.iter().count(), 0);
    }
}
