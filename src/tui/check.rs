//! Read-only checks of the things the server depends on but never changes.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::db::Db;
use crate::master::signer::Identity;

fn permissions(path: &str) -> Option<String> {
    let mode = std::fs::metadata(path).ok()?.mode() & 0o777;
    (mode & 0o077 != 0)
        .then(|| format!("{path} has mode {mode:o}; restrict it with `chmod 600 {path}`"))
}

fn sysctl(path: &str) -> bool {
    std::fs::read_to_string(path).is_ok_and(|v| v.trim() == "1")
}

/// Returns lines prefixed with `OK`, `!!` (will not start) or `--` (advice).
pub fn run(db: &Db, path: &Path) -> anyhow::Result<Vec<String>> {
    let settings = db.settings()?;
    let mut report = Vec::new();
    let mut add = |mark: &str, text: String| report.push(format!("{mark}  {text}"));

    match Identity::load(&settings.certificate_path, &settings.private_key_path) {
        Ok(_) => add("OK", "certificate and private key match".into()),
        Err(error) => add("!!", format!("TLS: {error:#}")),
    }
    for file in [settings.private_key_path.as_str(), &path.to_string_lossy()] {
        if let Some(warning) = permissions(file) {
            add("--", warning);
        }
    }
    match nix::unistd::User::from_name(&settings.run_as_user) {
        Ok(Some(user)) if !user.uid.is_root() => {
            add("OK", format!("account {} exists", settings.run_as_user));
        }
        _ => add(
            "!!",
            format!(
                "no usable account; run `useradd --system --shell /usr/sbin/nologin {}`",
                settings.run_as_user
            ),
        ),
    }
    if Path::new("/dev/net/tun").exists() {
        add("OK", "/dev/net/tun is available".into());
    } else {
        add("!!", "/dev/net/tun is missing (load the tun module)".into());
    }
    if db.users()?.iter().any(|u| u.enabled) {
        add("OK", "there is at least one enabled user".into());
    } else {
        add("--", "no enabled user yet".into());
    }

    if !sysctl("/proc/sys/net/ipv4/ip_forward") {
        add(
            "--",
            "IPv4 forwarding is off; clients reach only this host \
             (sysctl net.ipv4.ip_forward=1)"
                .into(),
        );
    }
    if settings.ipv6_pool.is_some() && !sysctl("/proc/sys/net/ipv6/conf/all/forwarding") {
        add(
            "--",
            "IPv6 forwarding is off (sysctl net.ipv6.conf.all.forwarding=1)".into(),
        );
    }
    add(
        "--",
        format!(
            "to reach other networks, route {} back to this host or add NAT yourself, e.g. \
             `nft add rule inet nat postrouting ip saddr {} masquerade`",
            settings.ipv4_pool, settings.ipv4_pool
        ),
    );
    add(
        "--",
        format!(
            "allow TCP {} and UDP {} in your firewall",
            settings.tcp_port, settings.udp_port
        ),
    );
    Ok(report)
}
