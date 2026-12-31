//! CSTP, the framing used on the TLS connection once the tunnel is up.

pub const DATA: u8 = 0;
pub const DPD_REQUEST: u8 = 3;
pub const DPD_RESPONSE: u8 = 4;
pub const DISCONNECT: u8 = 5;
pub const KEEPALIVE: u8 = 7;
pub const TERMINATE: u8 = 9;

pub const HEADER: usize = 8;

pub fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let length = u16::try_from(payload.len()).unwrap_or(0);
    let mut out = Vec::with_capacity(HEADER + usize::from(length));
    out.extend_from_slice(&[b'S', b'T', b'F', 1]);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&[kind, 0]);
    out.extend_from_slice(&payload[..usize::from(length)]);
    out
}

/// Returns `(type, payload length)`.
pub fn parse_header(header: &[u8; HEADER]) -> Option<(u8, usize)> {
    (header[..4] == [b'S', b'T', b'F', 1]).then(|| {
        (
            header[6],
            usize::from(u16::from_be_bytes([header[4], header[5]])),
        )
    })
}
