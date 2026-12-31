//! SQLite storage, the only place configuration lives.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rusqlite::{Connection, OptionalExtension, params};

mod transfer;
pub use transfer::UserImport;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS setting (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS user_group (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS user (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    group_id INTEGER REFERENCES user_group(id) ON DELETE SET NULL,
    static_ipv4 TEXT UNIQUE
);
CREATE TABLE IF NOT EXISTS net_entry (
    id INTEGER PRIMARY KEY,
    group_id INTEGER REFERENCES user_group(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    value TEXT NOT NULL
);
PRAGMA user_version = 1;
";

/// Names of all server settings, in the order the TUI shows them.
pub const SETTING_KEYS: [&str; 19] = [
    "listen_address",
    "tcp_port",
    "udp_port",
    "certificate_path",
    "private_key_path",
    "run_as_user",
    "tun_name",
    "ipv4_pool",
    "ipv6_pool",
    "mtu",
    "default_domain",
    "client_to_client",
    "dpd_seconds",
    "keepalive_seconds",
    "cookie_timeout_seconds",
    "rekey_seconds",
    "max_clients",
    "max_sessions_per_user",
    "max_auth_failures",
];

#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    pub listen_address: IpAddr,
    pub tcp_port: u16,
    /// Zero disables DTLS.
    pub udp_port: u16,
    pub certificate_path: String,
    pub private_key_path: String,
    pub run_as_user: String,
    pub tun_name: String,
    pub ipv4_pool: Ipv4Net,
    pub ipv6_pool: Option<Ipv6Net>,
    pub mtu: u16,
    pub default_domain: String,
    pub client_to_client: bool,
    pub dpd_seconds: u32,
    pub keepalive_seconds: u32,
    pub cookie_timeout_seconds: u32,
    pub rekey_seconds: u32,
    pub max_clients: u32,
    pub max_sessions_per_user: u32,
    pub max_auth_failures: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            listen_address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            tcp_port: 443,
            udp_port: 443,
            certificate_path: String::new(),
            private_key_path: String::new(),
            run_as_user: "ocserv-tiny".into(),
            tun_name: "vpns0".into(),
            ipv4_pool: Ipv4Net::new_assert(Ipv4Addr::new(10, 10, 0, 0), 24),
            ipv6_pool: None,
            mtu: 1400,
            default_domain: String::new(),
            client_to_client: false,
            dpd_seconds: 90,
            keepalive_seconds: 32,
            cookie_timeout_seconds: 300,
            rekey_seconds: 172_800,
            max_clients: 128,
            max_sessions_per_user: 2,
            max_auth_failures: 8,
        }
    }
}

fn is_domain(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
}

fn number<T: std::str::FromStr + PartialOrd + std::fmt::Display>(
    value: &str,
    min: T,
    max: T,
) -> Result<T> {
    let parsed: T = value.parse().map_err(|_| anyhow!("not a number"))?;
    ensure!(
        parsed >= min && parsed <= max,
        "must be between {min} and {max}"
    );
    Ok(parsed)
}

impl Settings {
    pub fn get(&self, key: &str) -> String {
        match key {
            "listen_address" => self.listen_address.to_string(),
            "tcp_port" => self.tcp_port.to_string(),
            "udp_port" => self.udp_port.to_string(),
            "certificate_path" => self.certificate_path.clone(),
            "private_key_path" => self.private_key_path.clone(),
            "run_as_user" => self.run_as_user.clone(),
            "tun_name" => self.tun_name.clone(),
            "ipv4_pool" => self.ipv4_pool.to_string(),
            "ipv6_pool" => self.ipv6_pool.map(|n| n.to_string()).unwrap_or_default(),
            "mtu" => self.mtu.to_string(),
            "default_domain" => self.default_domain.clone(),
            "client_to_client" => yes_no(self.client_to_client),
            "dpd_seconds" => self.dpd_seconds.to_string(),
            "keepalive_seconds" => self.keepalive_seconds.to_string(),
            "cookie_timeout_seconds" => self.cookie_timeout_seconds.to_string(),
            "rekey_seconds" => self.rekey_seconds.to_string(),
            "max_clients" => self.max_clients.to_string(),
            "max_sessions_per_user" => self.max_sessions_per_user.to_string(),
            "max_auth_failures" => self.max_auth_failures.to_string(),
            _ => String::new(),
        }
    }

    /// Parses and validates one setting.
    pub fn set(&mut self, key: &str, value: &str) -> Result<()> {
        let value = value.trim();
        match key {
            "listen_address" => self.listen_address = value.parse().context("not an IP address")?,
            "tcp_port" => self.tcp_port = number(value, 1, u16::MAX)?,
            "udp_port" => self.udp_port = number(value, 0, u16::MAX)?,
            "certificate_path" => self.certificate_path = value.into(),
            "private_key_path" => self.private_key_path = value.into(),
            "run_as_user" => {
                ensure!(
                    !value.is_empty() && value != "root",
                    "must be a non-root user"
                );
                self.run_as_user = value.into();
            }
            "tun_name" => {
                ensure!(
                    !value.is_empty() && value.len() <= 15 && is_domain(value),
                    "1 to 15 letters, digits, '-', '_' or '.'"
                );
                self.tun_name = value.into();
            }
            "ipv4_pool" => {
                let net: Ipv4Net = value.parse().context("expected a.b.c.d/len")?;
                ensure!(
                    (16..=30).contains(&net.prefix_len()),
                    "prefix must be /16 to /30"
                );
                self.ipv4_pool = net.trunc();
            }
            "ipv6_pool" => {
                self.ipv6_pool = if value.is_empty() {
                    None
                } else {
                    let net: Ipv6Net = value.parse().context("expected an IPv6 prefix")?;
                    ensure!(
                        (48..=112).contains(&net.prefix_len()),
                        "prefix must be /48 to /112"
                    );
                    Some(net.trunc())
                };
            }
            "mtu" => self.mtu = number(value, 1280, 1500)?,
            "default_domain" => {
                ensure!(
                    value.is_empty() || is_domain(value),
                    "not a valid domain name"
                );
                self.default_domain = value.into();
            }
            "client_to_client" => self.client_to_client = parse_yes_no(value)?,
            "dpd_seconds" => self.dpd_seconds = number(value, 5, 3600)?,
            "keepalive_seconds" => self.keepalive_seconds = number(value, 5, 3600)?,
            "cookie_timeout_seconds" => self.cookie_timeout_seconds = number(value, 10, 86_400)?,
            "rekey_seconds" => self.rekey_seconds = number(value, 0, 604_800)?,
            "max_clients" => self.max_clients = number(value, 1, 60_000)?,
            "max_sessions_per_user" => self.max_sessions_per_user = number(value, 0, 1000)?,
            "max_auth_failures" => self.max_auth_failures = number(value, 1, 1000)?,
            _ => bail!("unknown setting {key}"),
        }
        Ok(())
    }

    /// Whether switching to `other` requires new sockets, a new TUN device or a new runner.
    pub fn resources_differ(&self, other: &Settings) -> bool {
        self.listen_address != other.listen_address
            || self.tcp_port != other.tcp_port
            || self.udp_port != other.udp_port
            || self.run_as_user != other.run_as_user
            || self.tun_name != other.tun_name
            || self.ipv4_pool != other.ipv4_pool
            || self.ipv6_pool != other.ipv6_pool
            || self.mtu != other.mtu
    }

    pub fn ipv4_gateway(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.ipv4_pool.network()) + 1)
    }

    /// Whether clients may be given this IPv4 address.
    pub fn is_client_address(&self, address: Ipv4Addr) -> bool {
        self.ipv4_pool.contains(&address)
            && address != self.ipv4_pool.network()
            && address != self.ipv4_pool.broadcast()
            && address != self.ipv4_gateway()
    }

    pub fn ipv6_gateway(&self) -> Option<Ipv6Addr> {
        self.ipv6_pool
            .map(|n| Ipv6Addr::from(u128::from(n.network()) + 1))
    }
}

pub fn yes_no(value: bool) -> String {
    if value { "yes" } else { "no" }.into()
}

pub fn parse_yes_no(value: &str) -> Result<bool> {
    match value.to_ascii_lowercase().as_str() {
        "yes" | "y" | "true" | "1" => Ok(true),
        "no" | "n" | "false" | "0" => Ok(false),
        _ => bail!("expected yes or no"),
    }
}

/// Kinds of network entries pushed to clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetKind {
    Include,
    Exclude,
    Dns,
    SplitDns,
}

impl NetKind {
    pub const ALL: [NetKind; 4] = [
        NetKind::Include,
        NetKind::Exclude,
        NetKind::Dns,
        NetKind::SplitDns,
    ];

    pub fn name(self) -> &'static str {
        match self {
            NetKind::Include => "route-include",
            NetKind::Exclude => "route-exclude",
            NetKind::Dns => "dns",
            NetKind::SplitDns => "split-dns",
        }
    }

    pub fn parse(name: &str) -> Result<NetKind> {
        NetKind::ALL
            .into_iter()
            .find(|k| k.name() == name)
            .ok_or_else(|| anyhow!("kind must be route-include, route-exclude, dns or split-dns"))
    }

    /// Returns the canonical form of `value`, rejecting anything that is not safe to send.
    fn normalize(self, value: &str) -> Result<String> {
        let value = value.trim();
        Ok(match self {
            NetKind::Include | NetKind::Exclude => value
                .parse::<IpNet>()
                .context("expected a network such as 10.0.0.0/8")?
                .trunc()
                .to_string(),
            NetKind::Dns => value
                .parse::<IpAddr>()
                .context("expected an IP address")?
                .to_string(),
            NetKind::SplitDns => {
                ensure!(is_domain(value), "not a valid domain name");
                value.into()
            }
        })
    }
}

#[derive(Debug, Clone)]
pub struct Group {
    pub id: i64,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub enabled: bool,
    pub group_id: Option<i64>,
    pub static_ipv4: Option<Ipv4Addr>,
}

#[derive(Debug, Clone)]
pub struct NetEntry {
    pub id: i64,
    pub group_id: Option<i64>,
    pub kind: NetKind,
    pub value: String,
}

/// Network configuration pushed to one client.
#[derive(Debug, Clone, Default)]
pub struct NetworkProfile {
    pub include: Vec<IpNet>,
    pub exclude: Vec<IpNet>,
    pub dns: Vec<IpAddr>,
    pub split_dns: Vec<String>,
}

pub struct Db {
    conn: Connection,
}

fn check_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= 64 && !name.chars().any(char::is_control),
        "names are 1 to 64 printable characters"
    );
    Ok(())
}

impl Db {
    /// Opens the database, creating it with owner-only permissions.
    pub fn open(path: &Path) -> Result<Db> {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("cannot open {}", path.display()))?;
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", true)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Db { conn })
    }

    /// Changes whenever another connection commits.
    pub fn data_version(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("PRAGMA data_version", [], |r| r.get(0))?)
    }

    pub fn settings(&self) -> Result<Settings> {
        let mut settings = Settings::default();
        let mut statement = self.conn.prepare("SELECT key, value FROM setting")?;
        let rows = statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get(1)?)))?;
        for row in rows {
            let (key, value): (String, String) = row?;
            settings
                .set(&key, &value)
                .with_context(|| format!("invalid setting {key}"))?;
        }
        Ok(settings)
    }

    pub fn save_settings(&self, settings: &Settings) -> Result<()> {
        if let Some((user, address)) = self.users()?.into_iter().find_map(|u| {
            let address = u.static_ipv4?;
            (!settings.is_client_address(address)).then_some((u.username, address))
        }) {
            bail!("the pool does not cover the static address {address} of user {user}");
        }
        let transaction = self.conn.unchecked_transaction()?;
        for key in SETTING_KEYS {
            transaction.execute(
                "INSERT INTO setting (key, value) VALUES (?1, ?2)
                 ON CONFLICT (key) DO UPDATE SET value = ?2",
                params![key, settings.get(key)],
            )?;
        }
        Ok(transaction.commit()?)
    }

    pub fn groups(&self) -> Result<Vec<Group>> {
        let mut statement = self
            .conn
            .prepare("SELECT id, name FROM user_group ORDER BY name")?;
        let rows = statement.query_map([], |r| {
            Ok(Group {
                id: r.get(0)?,
                name: r.get(1)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Resolves a group name; an empty name means "no group".
    pub fn group_id(&self, name: &str) -> Result<Option<i64>> {
        if name.is_empty() {
            return Ok(None);
        }
        let id = self
            .conn
            .query_row("SELECT id FROM user_group WHERE name = ?1", [name], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(Some(id.ok_or_else(|| anyhow!("no group named {name}"))?))
    }

    pub fn save_group(&self, id: Option<i64>, name: &str) -> Result<()> {
        check_name(name)?;
        match id {
            Some(id) => self.conn.execute(
                "UPDATE user_group SET name = ?2 WHERE id = ?1",
                params![id, name],
            )?,
            None => self
                .conn
                .execute("INSERT INTO user_group (name) VALUES (?1)", [name])?,
        };
        Ok(())
    }

    /// Deletes a group and its network entries. Members become ungrouped.
    pub fn delete_group(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM user_group WHERE id = ?1", [id])?;
        Ok(())
    }

    pub fn users(&self) -> Result<Vec<User>> {
        self.query_users("ORDER BY username", [])
    }

    pub fn user(&self, username: &str) -> Result<Option<User>> {
        Ok(self.query_users("WHERE username = ?1", [username])?.pop())
    }

    fn query_users(&self, clause: &str, args: impl rusqlite::Params) -> Result<Vec<User>> {
        let mut statement = self.conn.prepare(&format!(
            "SELECT id, username, password_hash, enabled, group_id, static_ipv4 FROM user {clause}"
        ))?;
        let rows = statement.query_map(args, |r| {
            Ok(User {
                id: r.get(0)?,
                username: r.get(1)?,
                password_hash: r.get(2)?,
                enabled: r.get(3)?,
                group_id: r.get(4)?,
                static_ipv4: r.get::<_, Option<String>>(5)?.and_then(|s| s.parse().ok()),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Inserts (`id == 0`) or updates a user.
    pub fn save_user(&self, user: &User) -> Result<()> {
        check_name(&user.username)?;
        ensure!(!user.password_hash.is_empty(), "a password is required");
        if let Some(address) = user.static_ipv4 {
            let settings = self.settings()?;
            ensure!(
                settings.is_client_address(address),
                "the static address must be a free host address inside {}",
                settings.ipv4_pool
            );
        }
        let ip = user.static_ipv4.map(|a| a.to_string());
        if user.id == 0 {
            self.conn.execute(
                "INSERT INTO user (username, password_hash, enabled, group_id, static_ipv4)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    user.username,
                    user.password_hash,
                    user.enabled,
                    user.group_id,
                    ip
                ],
            )?;
        } else {
            self.conn.execute(
                "UPDATE user SET username = ?2, password_hash = ?3, enabled = ?4,
                 group_id = ?5, static_ipv4 = ?6 WHERE id = ?1",
                params![
                    user.id,
                    user.username,
                    user.password_hash,
                    user.enabled,
                    user.group_id,
                    ip
                ],
            )?;
        }
        Ok(())
    }

    pub fn delete_user(&self, id: i64) -> Result<()> {
        self.conn.execute("DELETE FROM user WHERE id = ?1", [id])?;
        Ok(())
    }

    pub fn net_entries(&self) -> Result<Vec<NetEntry>> {
        let mut statement = self.conn.prepare(
            "SELECT id, group_id, kind, value FROM net_entry ORDER BY group_id, kind, id",
        )?;
        let rows = statement.query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get::<_, String>(2)?, r.get(3)?))
        })?;
        let mut entries = Vec::new();
        for row in rows {
            let (id, group_id, kind, value) = row?;
            entries.push(NetEntry {
                id,
                group_id,
                kind: NetKind::parse(&kind)?,
                value,
            });
        }
        Ok(entries)
    }

    pub fn add_net_entry(&self, group_id: Option<i64>, kind: NetKind, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO net_entry (group_id, kind, value) VALUES (?1, ?2, ?3)",
            params![group_id, kind.name(), kind.normalize(value)?],
        )?;
        Ok(())
    }

    pub fn delete_net_entry(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM net_entry WHERE id = ?1", [id])?;
        Ok(())
    }

    /// A group's entries of one kind replace the global ones of that kind.
    pub fn network_profile(&self, group_id: Option<i64>) -> Result<NetworkProfile> {
        let entries = self.net_entries()?;
        let effective = |kind: NetKind| -> Vec<&str> {
            let of = |group: Option<i64>| -> Vec<&str> {
                entries
                    .iter()
                    .filter(|e| e.kind == kind && e.group_id == group)
                    .map(|e| e.value.as_str())
                    .collect()
            };
            match group_id.map(|id| of(Some(id))) {
                Some(own) if !own.is_empty() => own,
                _ => of(None),
            }
        };
        Ok(NetworkProfile {
            include: effective(NetKind::Include)
                .iter()
                .filter_map(|v| v.parse().ok())
                .collect(),
            exclude: effective(NetKind::Exclude)
                .iter()
                .filter_map(|v| v.parse().ok())
                .collect(),
            dns: effective(NetKind::Dns)
                .iter()
                .filter_map(|v| v.parse().ok())
                .collect(),
            split_dns: effective(NetKind::SplitDns)
                .iter()
                .map(|v| v.to_string())
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db() -> (Db, std::path::PathBuf) {
        let mut id = [0u8; 8];
        getrandom::fill(&mut id).unwrap();
        let path = std::env::temp_dir().join(format!("ocst-{}.db", u64::from_ne_bytes(id)));
        (Db::open(&path).unwrap(), path)
    }

    #[test]
    fn group_entries_replace_global_ones_per_kind() {
        let (db, path) = temp_db();
        db.save_group(None, "dev").unwrap();
        let dev = db.group_id("dev").unwrap();
        db.add_net_entry(None, NetKind::Include, "10.1.2.3/8")
            .unwrap();
        db.add_net_entry(None, NetKind::Dns, "10.0.0.53").unwrap();
        db.add_net_entry(dev, NetKind::Include, "192.168.0.0/16")
            .unwrap();

        let profile = db.network_profile(dev).unwrap();
        assert_eq!(profile.include, ["192.168.0.0/16".parse().unwrap()]);
        assert_eq!(profile.dns, ["10.0.0.53".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            db.network_profile(None).unwrap().include,
            ["10.0.0.0/8".parse().unwrap()]
        );
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn a_pool_change_cannot_strand_static_addresses() {
        let (db, path) = temp_db();
        db.save_user(&User {
            id: 0,
            username: "fixed".into(),
            password_hash: "x".into(),
            enabled: true,
            group_id: None,
            static_ipv4: Some("10.10.0.9".parse().unwrap()),
        })
        .unwrap();
        let mut settings = db.settings().unwrap();
        settings.set("ipv4_pool", "10.20.0.0/24").unwrap();
        assert!(db.save_settings(&settings).is_err());
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn rejects_values_that_could_inject_headers() {
        let (db, path) = temp_db();
        assert!(
            db.add_net_entry(None, NetKind::SplitDns, "a.com\r\nX: y")
                .is_err()
        );
        assert!(Settings::default().set("default_domain", "a b").is_err());
        assert!(db.save_group(None, "bad\nname").is_err());
        std::fs::remove_file(path).ok();
    }
}
