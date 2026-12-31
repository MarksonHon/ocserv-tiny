//! The minimal HTTP/1.1 subset spoken by VPN clients.

use anyhow::{Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 64 * 1024;

pub struct Request {
    pub method: String,
    pub path: String,
    headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn headers(&self) -> impl Iterator<Item = (&str, &str)> {
        self.headers.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }

    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("cookie"))
            .flat_map(|(_, v)| v.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .find(|(n, v)| *n == name && !v.is_empty())
            .map(|(_, v)| v)
    }
}

/// Reads one request; `buffer` keeps any bytes that follow it.
/// Returns `None` when the client closed the connection between requests.
pub async fn read_request<R: AsyncRead + Unpin>(
    stream: &mut R,
    buffer: &mut Vec<u8>,
) -> Result<Option<Request>> {
    loop {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut parsed = httparse::Request::new(&mut headers);
        // openconnect may send "CONNECT /path", which httparse accepts as a target.
        if let httparse::Status::Complete(head) = parsed.parse(buffer)? {
            let mut request = Request {
                method: parsed.method.unwrap_or_default().to_string(),
                path: parsed.path.unwrap_or_default().to_string(),
                headers: parsed
                    .headers
                    .iter()
                    .map(|h| {
                        (
                            h.name.to_string(),
                            String::from_utf8_lossy(h.value).into_owned(),
                        )
                    })
                    .collect(),
                body: Vec::new(),
            };
            ensure!(
                request.header("transfer-encoding").is_none(),
                "chunked requests are not supported"
            );
            let length = match request.header("content-length") {
                Some(value) if request.method != "CONNECT" => value.trim().parse::<usize>()?,
                _ => 0,
            };
            ensure!(length <= MAX_BODY, "request body too large");
            while buffer.len() < head + length {
                if stream.read_buf(buffer).await? == 0 {
                    bail!("connection closed inside a request");
                }
            }
            request.body = buffer[head..head + length].to_vec();
            buffer.drain(..head + length);
            return Ok(Some(request));
        }
        ensure!(buffer.len() < MAX_HEAD, "request headers too large");
        if stream.read_buf(buffer).await? == 0 {
            ensure!(buffer.is_empty(), "connection closed inside a request");
            return Ok(None);
        }
    }
}

pub async fn respond<W: AsyncWrite + Unpin>(
    stream: &mut W,
    status: &str,
    headers: &[(&str, String)],
    body: &str,
) -> Result<()> {
    let mut response = format!("HTTP/1.1 {status}\r\n");
    for (name, value) in headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    response.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    stream.write_all(response.as_bytes()).await?;
    Ok(stream.flush().await?)
}
