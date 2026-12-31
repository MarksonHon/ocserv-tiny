//! Failed login throttling.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(300);
const MAX_TRACKED: usize = 10_000;
/// Per account limit as a multiple of the per address limit, so that one address
/// cannot easily lock a user out.
const ACCOUNT_FACTOR: u32 = 5;

#[derive(Hash, PartialEq, Eq, Clone)]
enum Key {
    Address(IpAddr),
    Account(String),
}

/// IPv6 clients usually control a whole /64.
fn address_key(address: IpAddr) -> Key {
    Key::Address(match address.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX))),
        v4 => v4,
    })
}

#[derive(Default)]
pub struct Throttle {
    failures: HashMap<Key, VecDeque<Instant>>,
}

impl Throttle {
    fn count(&mut self, key: &Key, now: Instant) -> usize {
        let Some(times) = self.failures.get_mut(key) else {
            return 0;
        };
        while times
            .front()
            .is_some_and(|t| now.duration_since(*t) > WINDOW)
        {
            times.pop_front();
        }
        times.len()
    }

    pub fn allowed(&mut self, peer: IpAddr, username: &str, limit: u32, now: Instant) -> bool {
        self.count(&address_key(peer), now) < limit as usize
            && self.count(&Key::Account(username.into()), now)
                < limit.saturating_mul(ACCOUNT_FACTOR) as usize
    }

    pub fn record_failure(&mut self, peer: IpAddr, username: &str, now: Instant) {
        if self.failures.len() >= MAX_TRACKED {
            self.prune(now);
            if self.failures.len() >= MAX_TRACKED {
                self.failures.clear();
            }
        }
        for key in [address_key(peer), Key::Account(username.into())] {
            self.failures.entry(key).or_default().push_back(now);
        }
    }

    pub fn prune(&mut self, now: Instant) {
        self.failures.retain(|_, times| {
            times
                .back()
                .is_some_and(|t| now.duration_since(*t) <= WINDOW)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_an_address_and_its_ipv6_prefix_until_the_window_passes() {
        let mut throttle = Throttle::default();
        let now = Instant::now();
        let first: IpAddr = "2001:db8::1".parse().unwrap();
        let neighbour: IpAddr = "2001:db8::2".parse().unwrap();
        for name in ["a", "b", "c"] {
            throttle.record_failure(first, name, now);
        }
        assert!(!throttle.allowed(neighbour, "d", 3, now));
        assert!(throttle.allowed("192.0.2.1".parse().unwrap(), "a", 3, now));
        assert!(throttle.allowed(neighbour, "d", 3, now + WINDOW * 2));
    }
}
