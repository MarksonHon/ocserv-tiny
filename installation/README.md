# Installation packages

| Directory | Service manager | Packages |
|---|---|---|
| `systemd/` | systemd | Debian (`.deb`), Red Hat (`.rpm`), Arch Linux (`.pkg.tar.zst`), GNU builds |
| `openrc/` | OpenRC | Alpine (`.apk`), musl build |
| `openwrt/` | procd | OpenWrt 25.12+ (`.apk`), musl build |

Architectures are x86_64, aarch64 and armv7. There is no Red Hat package for
armv7. OpenWrt packages are named after the output of `cat /etc/apk/arch`.
GNU builds need glibc 2.28 or later.

## Install

The packages are not signed.

```sh
apt install ./installer-ocserv-tiny-debian-x86_64.deb
dnf install ./installer-ocserv-tiny-redhat-x86_64.rpm
pacman -U installer-ocserv-tiny-archlinux-x86_64.pkg.tar.zst
apk add --allow-untrusted ./installer-ocserv-tiny-alpine-x86_64.apk
apk add --allow-untrusted ./installer-ocserv-tiny-openwrt-x86_64.apk
```

Installing creates the `ocserv-tiny` account but does not enable the service.
Configure the server first, then start it:

| System | Database | Start |
|---|---|---|
| systemd | `/var/lib/ocserv-tiny/server.db` | `systemctl enable --now ocserv-tiny` |
| Alpine | `/var/lib/ocserv-tiny/server.db` | `rc-update add ocserv-tiny && rc-service ocserv-tiny start` |
| OpenWrt | `/etc/ocserv-tiny/server.db` | `/etc/init.d/ocserv-tiny enable && /etc/init.d/ocserv-tiny start` |

```sh
ocserv-tiny tui --db <database>
```

After renewing the certificate, run the service's `reload` action. Removing a
package keeps the database and the account.

## Build

With the binary built for a target (see the top level README), and
[nfpm](https://nfpm.goreleaser.com) and Python 3 installed:

```sh
installation/package.sh x86_64-unknown-linux-gnu
```

The results are written to `dist/`, together with a `.zip` holding the bare
binary. Build GNU targets as `<target>.2.28` with `cargo zigbuild` to keep the
glibc requirement.
