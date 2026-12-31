//! A CSTP tunnel: negotiation in response to CONNECT and the TLS data channel.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::server::TlsStream;
use tracing::{debug, info};

use super::hub::{DtlsKeys, Link, QUEUE, Stop};
use super::{Shared, cstp, http};
use crate::ipc::{Grant, RunnerConfig, ToMaster};

/// Bytes added around a tunnelled packet on the UDP path (IPv4, UDP, DTLS, type).
const OVERHEAD: u16 = 86;
const FLUSH_AFTER: usize = 64 * 1024;

/// Cipher names AnyConnect uses, with their TLS code points.
const RESUME_CIPHERS: [(&str, u16); 4] = [
    ("AES256-GCM-SHA384", 0x009d),
    ("AES128-GCM-SHA256", 0x009c),
    ("ECDHE-RSA-AES256-GCM-SHA384", 0xc030),
    ("ECDHE-RSA-AES128-GCM-SHA256", 0xc02f),
];

fn random() -> Result<[u8; 32]> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow!("no randomness: {e}"))?;
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_master_secret(value: &str) -> Option<[u8; 48]> {
    let value = value.trim();
    if value.len() != 96 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 48];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

struct Dtls {
    id: [u8; 32],
    keys: DtlsKeys,
    headers: Vec<(&'static str, String)>,
}

/// Picks the DTLS flavour the client asked for, if any.
fn negotiate_dtls(request: &http::Request, stream: &TlsStream<TcpStream>) -> Result<Option<Dtls>> {
    let offers = |header: &str, name: &str| {
        request
            .header(header)
            .is_some_and(|v| v.split(':').any(|c| c.trim() == name))
    };
    let id = random()?;
    if offers("X-DTLS-CipherSuite", "PSK-NEGOTIATE") {
        let key = stream
            .get_ref()
            .1
            .export_keying_material([0u8; 32], b"EXPORTER-openconnect-psk", None)
            .context("cannot export the DTLS key")?;
        return Ok(Some(Dtls {
            id,
            keys: DtlsKeys::Psk(key),
            headers: vec![
                ("X-DTLS-App-ID", hex(&id)),
                ("X-DTLS-CipherSuite", "PSK-NEGOTIATE".into()),
            ],
        }));
    }
    let Some(master) = request
        .header("X-DTLS-Master-Secret")
        .and_then(decode_master_secret)
    else {
        return Ok(None);
    };
    let Some(&(name, cipher)) = RESUME_CIPHERS
        .iter()
        .find(|(name, _)| offers("X-DTLS12-CipherSuite", name))
    else {
        return Ok(None);
    };
    Ok(Some(Dtls {
        id,
        keys: DtlsKeys::Resume { master, cipher },
        headers: vec![
            ("X-DTLS-Session-ID", hex(&id)),
            ("X-DTLS12-CipherSuite", name.into()),
        ],
    }))
}

fn tunnel_mtu(config: &RunnerConfig, request: &http::Request) -> u16 {
    let number = |name: &str| {
        request
            .header(name)
            .and_then(|v| v.trim().parse::<u16>().ok())
    };
    let path = number("X-CSTP-Base-MTU").unwrap_or(1500);
    let limit = path.saturating_sub(OVERHEAD).min(config.mtu);
    number("X-CSTP-MTU")
        .map_or(limit, |m| m.min(limit))
        .max(1280)
        .min(config.mtu)
}

fn netmask(prefix: u8) -> std::net::Ipv4Addr {
    ipnet::Ipv4Net::new(std::net::Ipv4Addr::UNSPECIFIED, prefix)
        .map_or(std::net::Ipv4Addr::BROADCAST, |n| n.netmask())
}

fn network_headers(
    config: &RunnerConfig,
    grant: &Grant,
    request: &http::Request,
) -> Vec<(&'static str, String)> {
    let types = request.header("X-CSTP-Address-Type");
    let wants = |kind: &str| types.is_none_or(|t| t.split(',').any(|v| v.trim() == kind));
    let ipv6 = grant.ipv6.filter(|_| types.is_some() && wants("IPv6"));
    let mut headers = Vec::new();
    if wants("IPv4") {
        headers.push(("X-CSTP-Address", grant.ipv4.to_string()));
        headers.push(("X-CSTP-Netmask", netmask(config.ipv4_prefix).to_string()));
    }
    if let Some(address) = ipv6 {
        let network = format!("{address}/{}", config.ipv6_prefix);
        if request
            .header("X-CSTP-Full-IPv6-Capability")
            .is_some_and(|v| v.trim() == "true")
        {
            headers.push(("X-CSTP-Address-IP6", network));
        } else {
            headers.push(("X-CSTP-Address", address.to_string()));
            headers.push(("X-CSTP-Netmask", network));
        }
    }
    for (routes, v4_name, v6_name) in [
        (
            &grant.include,
            "X-CSTP-Split-Include",
            "X-CSTP-Split-Include-IP6",
        ),
        (
            &grant.exclude,
            "X-CSTP-Split-Exclude",
            "X-CSTP-Split-Exclude-IP6",
        ),
    ] {
        for route in routes.iter().filter_map(|r| r.parse::<ipnet::IpNet>().ok()) {
            match route {
                ipnet::IpNet::V4(net) => {
                    headers.push((v4_name, format!("{}/{}", net.addr(), net.netmask())));
                }
                ipnet::IpNet::V6(net) if ipv6.is_some() => {
                    headers.push((v6_name, net.to_string()));
                }
                ipnet::IpNet::V6(_) => {}
            }
        }
    }
    for dns in &grant.dns {
        match dns {
            IpAddr::V4(_) => headers.push(("X-CSTP-DNS", dns.to_string())),
            IpAddr::V6(_) if ipv6.is_some() => headers.push(("X-CSTP-DNS-IP6", dns.to_string())),
            IpAddr::V6(_) => {}
        }
    }
    for domain in &grant.split_dns {
        headers.push(("X-CSTP-Split-DNS", domain.clone()));
    }
    if !config.default_domain.is_empty() {
        headers.push(("X-CSTP-Default-Domain", config.default_domain.clone()));
    }
    // With full tunnelling the client should not leak lookups past the VPN.
    let full = grant.include.is_empty() && grant.split_dns.is_empty() && !grant.dns.is_empty();
    headers.push(("X-CSTP-Tunnel-All-DNS", full.to_string()));
    headers
}

async fn read_frames<R: AsyncRead + Unpin>(
    shared: &Shared,
    link: &Link,
    mut stream: R,
    mut buffer: Vec<u8>,
) -> Result<bool> {
    loop {
        while buffer.len() >= cstp::HEADER {
            let mut header = [0u8; cstp::HEADER];
            header.copy_from_slice(&buffer[..cstp::HEADER]);
            let (kind, length) = cstp::parse_header(&header).context("bad CSTP header")?;
            let total = cstp::HEADER + length;
            if buffer.len() < total {
                break;
            }
            let payload = &buffer[cstp::HEADER..total];
            link.touch();
            match kind {
                cstp::DATA => {
                    link.prefer_udp(false);
                    shared.hub.client_packet(link, payload);
                }
                cstp::DPD_REQUEST => {
                    let _ = link.cstp.try_send(cstp::frame(cstp::DPD_RESPONSE, payload));
                }
                cstp::DPD_RESPONSE | cstp::KEEPALIVE => {}
                // 0xb0 means the user logged out; otherwise the client may resume.
                cstp::DISCONNECT | cstp::TERMINATE => {
                    let text = payload.get(1..).unwrap_or_default();
                    info!(
                        session = link.session,
                        kind,
                        code = ?payload.first(),
                        message = ?String::from_utf8_lossy(&text[..text.len().min(256)]),
                        "client closed the tunnel"
                    );
                    return Ok(payload.first() == Some(&0xb0));
                }
                other => ensure!(false, "unsupported CSTP packet type {other}"),
            }
            buffer.drain(..total);
        }
        buffer.reserve(4096);
        ensure!(
            stream.read_buf(&mut buffer).await? != 0,
            "connection closed"
        );
    }
}

async fn write_frames<W: AsyncWrite + Unpin>(
    link: &Link,
    stream: &mut W,
    queue: &mut mpsc::Receiver<Vec<u8>>,
    dpd: u64,
    keepalive: u64,
) -> Result<()> {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut sent = Instant::now();
    let mut probed = Instant::now();
    loop {
        tokio::select! {
            frame = queue.recv() => {
                let Some(mut frame) = frame else { return Ok(()) };
                // Clients expect exactly one frame per TLS record, so every frame is
                // written on its own and only the flush is shared.
                let mut batched = 0;
                loop {
                    stream.write_all(&frame).await?;
                    batched += frame.len();
                    if batched >= FLUSH_AFTER {
                        break;
                    }
                    let Ok(next) = queue.try_recv() else { break };
                    frame = next;
                }
                stream.flush().await?;
                sent = Instant::now();
            }
            _ = tick.tick() => {
                let idle = link.idle_seconds();
                ensure!(idle < 3 * dpd, "dead peer");
                let frame = if idle >= dpd && probed.elapsed().as_secs() >= dpd {
                    probed = Instant::now();
                    cstp::frame(cstp::DPD_REQUEST, &[])
                } else if sent.elapsed().as_secs() >= keepalive {
                    cstp::frame(cstp::KEEPALIVE, &[])
                } else {
                    continue;
                };
                stream.write_all(&frame).await?;
                stream.flush().await?;
                sent = Instant::now();
            }
        }
    }
}

pub async fn run(
    shared: Arc<Shared>,
    mut stream: TlsStream<TcpStream>,
    buffered: Vec<u8>,
    request: http::Request,
    peer: IpAddr,
) -> Result<()> {
    let grant = match request.cookie("webvpn") {
        Some(cookie) => shared.connect(cookie, peer).await?,
        None => None,
    };
    let Some(grant) = grant else {
        http::respond(&mut stream, "401 Unauthorized", &[], "").await?;
        return Ok(());
    };
    let settings = shared.settings();
    let config = &settings.config;
    let dtls = if config.udp_port == 0 {
        None
    } else {
        negotiate_dtls(&request, &stream)?
    };

    let mtu = tunnel_mtu(config, &request).to_string();
    let base_mtu = request
        .header("X-CSTP-Base-MTU")
        .and_then(|v| v.trim().parse::<u16>().ok())
        .unwrap_or(1500)
        .to_string();
    let dpd = config.dpd_seconds.to_string();
    let keepalive = config.keepalive_seconds.to_string();
    let (rekey_time, rekey_method) = if config.rekey_seconds == 0 {
        (None, "none")
    } else {
        (Some(config.rekey_seconds.to_string()), "new-tunnel")
    };

    let mut headers = vec![("X-CSTP-Version", "1".to_string())];
    headers.extend(network_headers(config, &grant, &request));
    headers.extend([
        ("X-CSTP-MTU", mtu.clone()),
        ("X-CSTP-Base-MTU", base_mtu),
        ("X-CSTP-DPD", dpd.clone()),
        ("X-CSTP-Keepalive", keepalive.clone()),
        ("X-CSTP-Rekey-Method", rekey_method.into()),
        ("X-CSTP-TCP-Keepalive", "false".into()),
        ("X-CSTP-Idle-Timeout", "none".into()),
        ("X-CSTP-Session-Timeout", "none".into()),
        ("X-CSTP-Disconnected-Timeout", "none".into()),
        // Cisco's mobile clients hang up unless the gateway claims to be licensed.
        ("X-CSTP-License", "accept".into()),
    ]);
    if let Some(time) = &rekey_time {
        headers.push(("X-CSTP-Rekey-Time", time.clone()));
    }
    if let Some(dtls) = &dtls {
        headers.extend(dtls.headers.clone());
        headers.extend([
            ("X-DTLS-Port", config.udp_port.to_string()),
            ("X-DTLS-MTU", mtu),
            ("X-DTLS-DPD", dpd),
            ("X-DTLS-Keepalive", keepalive),
            ("X-DTLS-Rekey-Method", rekey_method.into()),
        ]);
        if let Some(time) = rekey_time {
            headers.push(("X-DTLS-Rekey-Time", time));
        }
    }

    let (sender, mut queue) = mpsc::channel(QUEUE);
    let link = Arc::new(Link::new(
        (grant.session, grant.tunnel),
        grant.ipv4,
        grant.ipv6,
        dtls.map(|d| (d.id, d.keys)),
        sender,
    ));
    let mut stop = link.stop.subscribe();
    // Registered before the reply so that the client's ClientHello cannot race it.
    shared.hub.add(link.clone());

    let mut response = String::from("HTTP/1.1 200 CONNECTED\r\n");
    for (name, value) in &headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    response.push_str("\r\n");
    for (name, value) in request.headers() {
        debug!(
            session = link.session,
            "request {name}: {}",
            redact(name, value)
        );
    }
    for (name, value) in &headers {
        debug!(
            session = link.session,
            "response {name}: {}",
            redact(name, value)
        );
    }

    // A limited buffer could accept part of a frame and split it over two records.
    // `write_frames` bounds what is buffered by flushing regularly.
    stream.get_mut().1.set_buffer_limit(None);
    let (reader, mut writer) = tokio::io::split(stream);
    let dpd_seconds = u64::from(config.dpd_seconds);
    let keepalive_seconds = u64::from(config.keepalive_seconds);
    let outcome = async {
        writer.write_all(response.as_bytes()).await?;
        writer.flush().await?;
        tokio::select! {
            logout = read_frames(&shared, &link, reader, buffered) => logout,
            result = write_frames(&link, &mut writer, &mut queue, dpd_seconds, keepalive_seconds) => {
                result.map(|()| false)
            }
            _ = stop.wait_for(Option::is_some) => Ok(false),
        }
    }
    .await;

    let stopped = *link.stop.borrow();
    if stopped == Some(Stop::Kicked) {
        let mut payload = vec![0u8];
        payload.extend_from_slice(b"disconnected by the server");
        let goodbye = cstp::frame(cstp::DISCONNECT, &payload);
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            writer.write_all(&goodbye).await?;
            writer.shutdown().await
        })
        .await;
    }
    // Tells the DTLS task of this tunnel to finish as well.
    link.stop.send_if_modified(|stop| {
        let first = stop.is_none();
        stop.get_or_insert(Stop::Superseded);
        first
    });
    if shared.hub.remove(&link) {
        let logout = matches!(outcome, Ok(true));
        shared.master.send(&ToMaster::Disconnected {
            session: link.session,
            tunnel: link.tunnel,
            logout,
        })?;
    }
    match &outcome {
        Ok(_) => info!(session = link.session, %peer, "tunnel ended"),
        Err(error) => info!(session = link.session, %peer, "tunnel ended: {error:#}"),
    }
    outcome.map(|_| ())
}

/// Keeps credentials and key material out of the log.
fn redact<'a>(name: &str, value: &'a str) -> &'a str {
    let secret = ["cookie", "secret", "session-id", "app-id"];
    let name = name.to_ascii_lowercase();
    if secret.iter().any(|s| name.contains(s)) {
        "<redacted>"
    } else {
        value
    }
}
