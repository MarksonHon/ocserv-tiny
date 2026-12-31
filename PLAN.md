# Design and plan

## Goals

- Compatible with OpenConnect and AnyConnect clients.
- One SQLite file holds all configuration; passwords are stored as Argon2id
  hashes.
- Only VPN work: authentication, transports and the TUN device. No other system
  configuration is changed.
- Configuration through a TUI.
- `plain` (username and password) authentication only.
- Users, groups and kicking connected users.

Not planned: certificate, RADIUS, PAM or OIDC authentication; compression; old
client compatibility (including `DTLS1_BAD_VER`); certificate or key management;
virtual hosts, camouflage and `occtl`.

## Architecture

```
TUI ──► SQLite ◄── master (root): configuration, private key, password checks,
 │                 │              sessions, addresses, TUN ◄─► kernel
 └─ admin socket ──┘
                   │ SEQPACKET pairs: control, signing, packets; fd passing
client ◄─TCP/UDP─► runner (unprivileged): TLS, DTLS, HTTP, XML, CSTP
```

| Module | Role |
|---|---|
| `db` | Schema, validation, settings |
| `ipc` | Master/runner messages and fd passing |
| `master` | Process supervision, authentication, sessions, signing, TUN relay |
| `runner` | TLS, HTTP, authentication XML, CSTP, DTLS, packet routing |
| `admin` | Local socket for listing and disconnecting sessions |
| `tui` | Configuration interface |
| `sys`, `runner/ossl` | The only places with `unsafe` |

Decisions:

- The private key never leaves the master. TLS uses rustls with a remote
  signer; the master signs only data shaped like a TLS server handshake and
  rate limits requests. DTLS uses OpenSSL and needs no certificate key.
- All clients share one TUN device. The runner routes by destination address,
  checks source addresses and isolates clients unless configured otherwise.
- The runner never holds the TUN descriptor. A master thread relays packets and
  checks source addresses again, so a compromised runner cannot invent them.
  This costs a copy per packet.
- Every CSTP frame gets its own TLS record, as `openconnect` requires.
- Sessions live in the master, so clients can resume after a runner crash.
- rustls has no renegotiation, so CSTP rekey uses `new-tunnel`.
- A user belongs to at most one group.
- UDP replies are sent from the address the client used (`IP_PKTINFO`), which
  matters on multi-homed hosts.

## Verification

CI builds with Zig as the C compiler and runs `tests/e2e.sh` with the
`openconnect` client against the static release binary, once per protocol
(OpenConnect PSK and AnyConnect session resumption) plus behaviour tests.

The closed-source Cisco clients are tested manually by the maintainer and are
not claimed to work until then.

## Possible later work

- seccomp and Landlock sandboxing of the runner, and a hardened systemd unit.
- Fuzzing of the HTTP, XML, CSTP, ClientHello and IPC parsers.
- Throughput benchmarks; a multi-queue TUN only if they show a need.
- Persisting sessions across server restarts.
