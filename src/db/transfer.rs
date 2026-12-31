use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use argon2::password_hash::phc::PasswordHash;
use rusqlite::params;
use serde::{Deserialize, Serialize};

use super::{Db, NetKind, SETTING_KEYS, Settings, check_name};

const MAX_FILE_SIZE: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum UserImport {
    Replace,
    Overwrite,
    Skip,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Backup {
    version: u32,
    settings: BTreeMap<String, String>,
    groups: Vec<String>,
    users: Vec<BackupUser>,
    network: Vec<BackupNetwork>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupUser {
    username: String,
    password_hash: String,
    enabled: bool,
    group: Option<String>,
    static_ipv4: Option<Ipv4Addr>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupNetwork {
    group: Option<String>,
    kind: String,
    value: String,
}

impl Db {
    /// Writes a consistent snapshot to a new owner-only file.
    pub fn export_json(&self, path: &Path) -> Result<()> {
        let transaction = self.conn.unchecked_transaction()?;
        let groups = self.groups()?;
        let names: HashMap<_, _> = groups.iter().map(|g| (g.id, g.name.clone())).collect();
        let group_name = |id: Option<i64>| -> Result<Option<String>> {
            id.map(|id| names.get(&id).cloned().context("unknown group in database"))
                .transpose()
        };
        let settings = self.settings()?;
        let backup = Backup {
            version: 1,
            settings: SETTING_KEYS
                .iter()
                .map(|key| ((*key).to_owned(), settings.get(key)))
                .collect(),
            groups: groups.into_iter().map(|g| g.name).collect(),
            users: self
                .users()?
                .into_iter()
                .map(|user| {
                    Ok(BackupUser {
                        username: user.username,
                        password_hash: user.password_hash,
                        enabled: user.enabled,
                        group: group_name(user.group_id)?,
                        static_ipv4: user.static_ipv4,
                    })
                })
                .collect::<Result<_>>()?,
            network: self
                .net_entries()?
                .into_iter()
                .map(|entry| {
                    Ok(BackupNetwork {
                        group: group_name(entry.group_id)?,
                        kind: entry.kind.name().into(),
                        value: entry.value,
                    })
                })
                .collect::<Result<_>>()?,
        };
        let mut bytes = serde_json::to_vec_pretty(&backup)?;
        bytes.push(b'\n');
        ensure!(bytes.len() as u64 <= MAX_FILE_SIZE, "backup is too large");
        transaction.commit()?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("cannot create {}", path.display()))?;
        file.write_all(&bytes)
            .with_context(|| format!("cannot write {}", path.display()))?;
        Ok(())
    }
}

impl Db {
    /// Validates and applies a backup in a single transaction.
    pub fn import_json(&self, path: &Path, mode: UserImport) -> Result<()> {
        let file =
            std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        let mut bytes = Vec::new();
        file.take(MAX_FILE_SIZE + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= MAX_FILE_SIZE, "backup is too large");
        let backup: Backup = serde_json::from_slice(&bytes).context("invalid backup JSON")?;
        ensure!(backup.version == 1, "unsupported backup version");
        ensure!(
            backup.settings.len() == SETTING_KEYS.len(),
            "backup must contain every server setting"
        );
        let mut settings = Settings::default();
        for (key, value) in &backup.settings {
            settings
                .set(key, value)
                .with_context(|| format!("invalid setting {key}"))?;
        }
        let mut names = HashSet::new();
        for group in &backup.groups {
            check_name(group)?;
            ensure!(names.insert(group.as_str()), "duplicate group {group}");
        }
        let check_group = |group: &Option<String>| -> Result<()> {
            if let Some(group) = group {
                ensure!(names.contains(group.as_str()), "unknown group {group}");
            }
            Ok(())
        };
        let mut usernames = HashSet::new();
        for user in &backup.users {
            check_name(&user.username)?;
            ensure!(
                user.username.len() <= crate::ipc::MAX_USERNAME,
                "username too long"
            );
            ensure!(
                usernames.insert(user.username.as_str()),
                "duplicate user {}",
                user.username
            );
            let hash = PasswordHash::new(&user.password_hash)
                .map_err(|_| anyhow::anyhow!("invalid password hash for {}", user.username))?;
            ensure!(
                hash.algorithm.as_str() == "argon2id" && hash.salt.is_some() && hash.hash.is_some(),
                "invalid Argon2id hash for {}",
                user.username
            );
            check_group(&user.group)?;
        }
        for entry in &backup.network {
            check_group(&entry.group)?;
            NetKind::parse(&entry.kind)?.normalize(&entry.value)?;
        }

        let tx = self.conn.unchecked_transaction()?;
        let existing = self.users()?;
        let existing_names: HashSet<_> = existing.iter().map(|u| u.username.as_str()).collect();
        let imported: Vec<_> = backup
            .users
            .iter()
            .filter(|u| {
                !matches!(mode, UserImport::Skip) || !existing_names.contains(u.username.as_str())
            })
            .collect();
        let mut addresses = HashSet::new();
        for (username, address) in existing
            .iter()
            .filter(|u| {
                !matches!(mode, UserImport::Replace)
                    && (matches!(mode, UserImport::Skip)
                        || !usernames.contains(u.username.as_str()))
            })
            .map(|u| (u.username.as_str(), u.static_ipv4))
            .chain(
                imported
                    .iter()
                    .map(|u| (u.username.as_str(), u.static_ipv4)),
            )
        {
            if let Some(address) = address {
                ensure!(
                    settings.is_client_address(address),
                    "invalid static address {address} for {username}"
                );
                ensure!(
                    addresses.insert(address),
                    "duplicate static address {address}"
                );
            }
        }
        for (key, value) in &backup.settings {
            tx.execute(
                "INSERT INTO setting (key, value) VALUES (?1, ?2)
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )?;
        }
        for group in &backup.groups {
            tx.execute(
                "INSERT INTO user_group (name) VALUES (?1) ON CONFLICT (name) DO NOTHING",
                [group],
            )?;
        }
        tx.execute("DELETE FROM net_entry WHERE group_id IS NULL", [])?;
        for group in &backup.groups {
            tx.execute("DELETE FROM net_entry WHERE group_id = (SELECT id FROM user_group WHERE name = ?1)", [group])?;
        }
        for entry in &backup.network {
            tx.execute(
                "INSERT INTO net_entry (group_id, kind, value) VALUES ((SELECT id FROM user_group WHERE name = ?1), ?2, ?3)",
                params![entry.group, entry.kind, NetKind::parse(&entry.kind)?.normalize(&entry.value)?],
            )?;
        }
        if matches!(mode, UserImport::Replace) {
            tx.execute("DELETE FROM user", [])?;
        } else {
            for user in &imported {
                tx.execute(
                    "UPDATE user SET static_ipv4 = NULL WHERE username = ?1",
                    [&user.username],
                )?;
            }
        }
        for user in imported {
            tx.execute(
                "INSERT INTO user (username, password_hash, enabled, group_id, static_ipv4)
                 VALUES (?1, ?2, ?3, (SELECT id FROM user_group WHERE name = ?4), ?5)
                 ON CONFLICT (username) DO UPDATE SET password_hash = excluded.password_hash,
                 enabled = excluded.enabled, group_id = excluded.group_id, static_ipv4 = excluded.static_ipv4",
                params![user.username, user.password_hash, user.enabled, user.group, user.static_ipv4.map(|a| a.to_string())],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use super::*;
    use crate::db::User;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let mut random = [0; 8];
            getrandom::fill(&mut random).unwrap();
            let path =
                std::env::temp_dir().join(format!("ocst-transfer-{}", u64::from_ne_bytes(random)));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn db(&self, name: &str) -> Db {
            Db::open(&self.0.join(name)).unwrap()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn add_user(db: &Db, name: &str, hash: &str, address: &str) {
        db.save_user(&User {
            id: 0,
            username: name.into(),
            password_hash: hash.into(),
            enabled: true,
            group_id: None,
            static_ipv4: Some(address.parse().unwrap()),
        })
        .unwrap();
    }

    #[test]
    fn roundtrip_merge_modes_and_permissions() {
        let dir = Scratch::new();
        let source = dir.db("source.db");
        let hash = crate::password::hash("password").unwrap();
        source.save_group(None, "staff").unwrap();
        source
            .add_net_entry(None, NetKind::Dns, "10.0.0.53")
            .unwrap();
        add_user(&source, "alice", &hash, "10.10.0.2");
        add_user(&source, "bob", &hash, "10.10.0.3");
        let mut alice = source.user("alice").unwrap().unwrap();
        alice.group_id = source.group_id("staff").unwrap();
        source.save_user(&alice).unwrap();
        let backup = dir.0.join("backup.json");
        source.export_json(&backup).unwrap();
        assert_eq!(
            std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(source.export_json(&backup).is_err());
        for mode in [UserImport::Replace, UserImport::Overwrite, UserImport::Skip] {
            let dest = dir.db(&format!("{mode:?}.db"));
            add_user(&dest, "alice", &hash, "10.10.0.4");
            add_user(&dest, "other", &hash, "10.10.0.5");
            dest.save_group(None, "other-group").unwrap();
            dest.add_net_entry(
                dest.group_id("other-group").unwrap(),
                NetKind::Dns,
                "10.0.0.9",
            )
            .unwrap();
            dest.import_json(&backup, mode).unwrap();
            assert_eq!(
                dest.user("alice")
                    .unwrap()
                    .unwrap()
                    .static_ipv4
                    .unwrap()
                    .to_string(),
                if matches!(mode, UserImport::Skip) {
                    "10.10.0.4"
                } else {
                    "10.10.0.2"
                }
            );
            assert!(dest.user("bob").unwrap().is_some());
            assert_eq!(
                dest.user("other").unwrap().is_some(),
                !matches!(mode, UserImport::Replace)
            );
            assert!(dest.group_id("staff").unwrap().is_some());
            if !matches!(mode, UserImport::Skip) {
                assert_eq!(
                    dest.user("alice").unwrap().unwrap().group_id,
                    dest.group_id("staff").unwrap()
                );
            }
            assert_eq!(
                dest.network_profile(None).unwrap().dns[0].to_string(),
                "10.0.0.53"
            );
            assert_eq!(
                dest.network_profile(dest.group_id("other-group").unwrap())
                    .unwrap()
                    .dns[0]
                    .to_string(),
                "10.0.0.9"
            );
            assert!(crate::password::verify(
                "password",
                &dest.user("bob").unwrap().unwrap().password_hash
            ));
        }
    }

    #[test]
    fn failed_import_is_atomic_and_swapped_addresses_work() {
        let dir = Scratch::new();
        let source = dir.db("source.db");
        let dest = dir.db("dest.db");
        let hash = crate::password::hash("password").unwrap();
        add_user(&source, "alice", &hash, "10.10.0.3");
        add_user(&source, "bob", &hash, "10.10.0.2");
        add_user(&dest, "alice", &hash, "10.10.0.2");
        add_user(&dest, "bob", &hash, "10.10.0.3");
        add_user(&dest, "other", &hash, "10.10.0.4");
        let backup = dir.0.join("backup.json");
        source.export_json(&backup).unwrap();
        dest.import_json(&backup, UserImport::Overwrite).unwrap();
        assert_eq!(
            dest.user("alice")
                .unwrap()
                .unwrap()
                .static_ipv4
                .unwrap()
                .to_string(),
            "10.10.0.3"
        );

        let mut data: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&backup).unwrap()).unwrap();
        data["settings"]["tcp_port"] = "4443".into();
        data["users"][0]["static_ipv4"] = "10.10.0.4".into();
        std::fs::write(&backup, serde_json::to_vec(&data).unwrap()).unwrap();
        assert!(dest.import_json(&backup, UserImport::Overwrite).is_err());
        assert_eq!(dest.settings().unwrap().tcp_port, 443);
        assert_eq!(
            dest.user("alice")
                .unwrap()
                .unwrap()
                .static_ipv4
                .unwrap()
                .to_string(),
            "10.10.0.3"
        );
        data["users"][0]["static_ipv4"] = "10.10.0.3".into();
        std::fs::write(&backup, serde_json::to_vec(&data).unwrap()).unwrap();
        dest.conn
            .execute_batch(
                "CREATE TRIGGER reject_import BEFORE UPDATE ON user
                 BEGIN SELECT RAISE(ABORT, 'test failure'); END;",
            )
            .unwrap();
        assert!(dest.import_json(&backup, UserImport::Overwrite).is_err());
        assert_eq!(dest.settings().unwrap().tcp_port, 443);
    }
}
