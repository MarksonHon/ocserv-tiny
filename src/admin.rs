//! Root-only control socket used by the TUI to list and kick sessions.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

const MAX_FRAME: usize = 16 << 20;

#[derive(Debug, Serialize, Deserialize)]
pub enum Request {
    List,
    Kick { session: u64 },
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Reply {
    Sessions(Vec<SessionInfo>),
    Kicked(bool),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: u64,
    pub username: String,
    pub group: String,
    pub address: String,
    pub peer: String,
    pub connected: bool,
    pub age_seconds: u64,
}

pub fn socket_path(db: &Path) -> PathBuf {
    let mut name = db.as_os_str().to_owned();
    name.push(".sock");
    name.into()
}

pub fn write_frame<T: Serialize>(stream: &mut UnixStream, value: &T) -> Result<()> {
    let data = postcard::to_stdvec(value)?;
    stream.write_all(&u32::try_from(data.len())?.to_be_bytes())?;
    Ok(stream.write_all(&data)?)
}

pub fn read_frame<T: DeserializeOwned>(stream: &mut UnixStream) -> Result<T> {
    let mut length = [0u8; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    ensure!(length <= MAX_FRAME, "admin frame too large");
    let mut data = vec![0; length];
    stream.read_exact(&mut data)?;
    Ok(postcard::from_bytes(&data)?)
}

pub fn request(db: &Path, request: &Request) -> Result<Reply> {
    let path = socket_path(db);
    let mut stream = UnixStream::connect(&path)
        .with_context(|| format!("server is not running ({})", path.display()))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    write_frame(&mut stream, request)?;
    read_frame(&mut stream)
}
