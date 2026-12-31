//! Scriptable database and session control for the end-to-end tests.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use ocserv_tiny::admin::{self, Reply, Request};
use ocserv_tiny::db::{Db, NetKind, User};
use ocserv_tiny::password;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let path = PathBuf::from(args.next().context("usage: testctl DB COMMAND ...")?);
    let args: Vec<String> = args.collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["set", key, value] => {
            let db = Db::open(&path)?;
            let mut settings = db.settings()?;
            settings.set(key, value)?;
            db.save_settings(&settings)?;
        }
        ["group", name] => Db::open(&path)?.save_group(None, name)?,
        ["user", name, secret, group @ ..] => {
            let db = Db::open(&path)?;
            db.save_user(&User {
                id: 0,
                username: (*name).into(),
                password_hash: password::hash(secret)?,
                enabled: true,
                group_id: db.group_id(group.first().copied().unwrap_or(""))?,
                static_ipv4: None,
            })?;
        }
        ["disable", name] => {
            let db = Db::open(&path)?;
            let mut user = db.user(name)?.context("no such user")?;
            user.enabled = false;
            db.save_user(&user)?;
        }
        ["net", group, kind, value] => {
            let db = Db::open(&path)?;
            let group = db.group_id(if *group == "-" { "" } else { group })?;
            db.add_net_entry(group, NetKind::parse(kind)?, value)?;
        }
        ["kick", name] => {
            let Reply::Sessions(sessions) = admin::request(&path, &Request::List)? else {
                bail!("unexpected reply");
            };
            let session = sessions
                .iter()
                .find(|s| s.username == *name && s.connected)
                .context("no connected session")?;
            admin::request(
                &path,
                &Request::Kick {
                    session: session.id,
                },
            )?;
        }
        ["sessions"] => {
            let Reply::Sessions(sessions) = admin::request(&path, &Request::List)? else {
                bail!("unexpected reply");
            };
            for s in sessions {
                println!("{} {} {} {}", s.username, s.address, s.peer, s.connected);
            }
        }
        _ => bail!("unknown command"),
    }
    Ok(())
}
