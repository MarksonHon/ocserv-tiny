# ocserv-tiny

A small VPN server for Linux, written in Rust, that speaks the protocol of
[ocserv](https://ocserv.gitlab.io/www/) to OpenConnect and AnyConnect clients.

## Scope

- Password authentication only (users are stored in SQLite with Argon2id hashes).
- TLS (CSTP) and DTLS 1.2 transports. DTLS is negotiated either with
  `PSK-NEGOTIATE` (OpenConnect) or by resuming a session the server makes up
  (AnyConnect).
- All configuration lives in one SQLite file and is edited with a built-in TUI.
- Users, user groups with their own routes and DNS, live session list and kick.
- The program creates its TUN device and sockets and nothing else. Firewall,
  NAT, forwarding, DNS and certificates are yours to manage.

### Compatibility

| Client | Status |
|---|---|
| `openconnect`, OpenConnect protocol | tested automatically |
| `openconnect` in AnyConnect DTLS mode | tested automatically |
| Cisco AnyConnect / Secure Client | **not tested in CI**; AnyConnect 5.1.16 for iOS was tested by hand |

Clients that only support pre-standard DTLS (`DTLS1_BAD_VER`), compression and
other legacy behaviour are not supported.

## Build

```sh
cargo build --release                      # uses the system OpenSSL
cargo build --release --features vendored  # builds OpenSSL from source
```

To cross-compile with Zig as the C compiler, as CI does:

```sh
cargo zigbuild --release --features vendored --target x86_64-unknown-linux-musl
```

## Install

Packages for Debian, Red Hat, Arch Linux, Alpine and OpenWrt, with their
service files, are described in [installation/](installation/README.md). They
create the account below for you.

## Set up

1. Create the unprivileged account the network process runs as:

   ```sh
   useradd --system --shell /usr/sbin/nologin ocserv-tiny
   ```

2. Obtain a certificate and private key in PEM format, for example with an ACME
   client. AnyConnect expects a certificate from a trusted CA.

3. Configure the server:

   ```sh
   install -d -m 700 /etc/ocserv-tiny
   ocserv-tiny tui --db /etc/ocserv-tiny/server.db
   ```

   Set `certificate_path` and `private_key_path`, add a user, and look at the
   **Check** tab, which reports what is missing without changing anything.

4. Start it as root:

   ```sh
   ocserv-tiny serve --db /etc/ocserv-tiny/server.db
   ```

5. To let clients reach more than the server itself, enable forwarding and
   either route the pool back to this host or masquerade it, for example:

   ```sh
   sysctl net.ipv4.ip_forward=1
   nft add table inet nat
   nft add chain inet nat postrouting '{ type nat hook postrouting priority srcnat; }'
   nft add rule inet nat postrouting ip saddr 10.10.0.0/24 masquerade
   ```

   Open the TCP and UDP ports in your firewall.

Clients connect with, for example, `openconnect https://vpn.example.com`.
The log level is taken from `RUST_LOG` (`error` to `trace`).

## Configuration

| Setting | Default | Meaning |
|---|---|---|
| `listen_address` | `0.0.0.0` | Address to listen on |
| `tcp_port`, `udp_port` | `443` | `udp_port = 0` disables DTLS |
| `certificate_path`, `private_key_path` | empty | PEM files |
| `run_as_user` | `ocserv-tiny` | Account of the network process |
| `tun_name` | `vpns0` | TUN device name |
| `ipv4_pool`, `ipv6_pool` | `10.10.0.0/24`, none | Client addresses; the first one is the gateway |
| `mtu` | `1400` | Tunnel MTU |
| `default_domain` | empty | Search domain sent to clients |
| `client_to_client` | `no` | Allow clients to reach each other |
| `dpd_seconds`, `keepalive_seconds` | `90`, `32` | Dead peer detection and keepalive |
| `cookie_timeout_seconds` | `300` | How long a disconnected session can be resumed |
| `rekey_seconds` | `172800` | Tunnel rekey interval, `0` to disable |
| `max_clients` | `128` | Concurrent sessions |
| `max_sessions_per_user` | `2` | `0` for no limit |
| `max_auth_failures` | `8` | Failed logins per address before it is throttled |

A user belongs to at most one group. Network entries are global or belong to a
group; a group's entries of one kind (`route-include`, `route-exclude`, `dns`,
`split-dns`) replace the global entries of that kind.

### DNS

The server does not run, proxy or intercept DNS. Add `dns` entries in the
**Network** tab to send DNS server addresses to clients, and optionally set
`default_domain` in **Server** as a search domain. IPv6 DNS addresses are sent
only when the client receives an IPv6 VPN address. Make sure the configured
servers are reachable from the VPN and permit both UDP and TCP port 53.

Add `split-dns` entries to request DNS routing for specific domains. Client
support and actual resolver behaviour vary. If DNS is configured and neither
`route-include` nor `split-dns` is configured, the server asks the client to
tunnel all DNS queries. Otherwise it does not make that request. Without DNS
entries, no DNS server address is pushed; the client decides what to use.

### JSON import and export

Export creates a new JSON file with mode `0600`; it will not overwrite an
existing file. The file contains server settings, groups, network entries and
users, including **password hashes**. It contains certificate and private key
paths, but not the certificate or private key files. Protect backups like
credentials. The SQLite database remains the server's configuration store.

```sh
ocserv-tiny export --db /etc/ocserv-tiny/server.db --output backup.json
ocserv-tiny import --db /etc/ocserv-tiny/server.db --input backup.json --users skip
```

In the TUI's **Server** tab, `x` exports and `i` imports; importing requires
confirmation. Export requires an existing database; import creates one if
needed. JSON format version 1 stores all settings, group names, users and
network entries. Import validates
the entire file and applies it in one database transaction. Settings are
replaced, groups are merged by name, and global network entries and entries
for every imported group are replaced. Other groups and their entries remain.
Choose how to handle users:

- `replace`: replace all users, deleting users absent from the backup.
- `overwrite`: replace users with matching names and retain other users.
- `skip`: keep users with matching names and import only new users.

Static addresses must be unique and fit the imported IPv4 pool, including
those retained by the chosen strategy. A conflict rejects the entire import.
Importing changes to a running server can disconnect users or restart its
network process, as described below.

### Applying changes

The server notices database changes by itself.

- Changes to a user (disable, delete, password, group, address) disconnect that
  user.
- Changes to ports, listen address, account, TUN, MTU or address pools restart
  the network process and drop all sessions. A pool that does not cover every
  static address is rejected.
- After renewing the certificate, send `SIGHUP` to the server to load it.
  Existing connections are kept.

Live sessions are listed and disconnected in the **Sessions** tab. The TUI talks
to the server through `<database>.sock`.

## Security model

`serve` runs as two processes:

- The **master** runs as root. It reads the database, keeps the private key,
  checks passwords, assigns addresses and owns the TUN device.
- The **runner** runs as `run_as_user` with no capabilities and
  `no_new_privs`. It does all parsing of network input. It cannot read the
  database or the key and asks the master for TLS signatures. It exchanges
  packets with the TUN device only through the master, which drops those whose
  source is not the address of a connected client.

A compromised runner still sees the traffic and passwords passing through it,
can send packets as any client that is connected at that moment, can ignore
client isolation and can ask for handshake signatures while it is under
control. All clients share one runner and one TUN device.

Restarting the server ends all sessions; clients have to log in again.

## Test

```sh
cargo test
cargo build --all-targets && tests/e2e.sh
```

`tests/e2e.sh` drives a real `openconnect` client against the server in private
network namespaces. It needs `openconnect`, `iproute2`, `ping`, `nft`, `socat` and
`openssl`, and either root or unprivileged user namespaces with a subordinate
uid range.

## License

GPL-3.0-or-later.
