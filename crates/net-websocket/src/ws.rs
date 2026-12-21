//! WebSocket (RFC 6455) for both sides: the client handshake through [`crate::client::Client`] (so the policy, the
//! firewall and TLS apply as for any request), the server answer for [`crate::server`], and the frames in between
//! with masking, fragmented messages, ping and pong, close codes, UTF-8 checks and a size limit.

use crate::client::Client;
use crate::stream::{Buffered, Stream};
use anyhow::{Context, Result, bail, ensure};
use extras::digest::Sha1;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
pub const DEFAULT_MAX_MESSAGE: usize = 16 << 20;

/// The `Sec-WebSocket-Accept` value for a `Sec-WebSocket-Key`.
pub fn accept_key(key: &str) -> String {
    let mut hash = Sha1::new();
    hash.update(key.trim().as_bytes());
    hash.update(GUID.as_bytes());
    extras::encoding::base64(&hash.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<(u16, String)>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

pub struct WebSocket<S> {
    io: Buffered<S>,
    role: Role,
    max_message: usize,
    closed: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WebSocket<S> {
    /// Wraps a connection that has finished the handshake; `leftover` holds bytes read past it.
    pub fn new(stream: S, leftover: Vec<u8>, role: Role) -> Self {
        Self { io: Buffered::with_leftover(stream, leftover), role, max_message: DEFAULT_MAX_MESSAGE, closed: false }
    }

    pub fn from_buffered(io: Buffered<S>, role: Role) -> Self {
        Self { io, role, max_message: DEFAULT_MAX_MESSAGE, closed: false }
    }

    pub fn max_message(mut self, bytes: usize) -> Self {
        self.max_message = bytes;
        self
    }

    pub fn get_ref(&self) -> &S {
        &self.io.inner
    }

    async fn write_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<()> {
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | opcode);
        let mask_bit = if self.role == Role::Client { 0x80 } else { 0 };
        match payload.len() {
            n if n < 126 => frame.push(mask_bit | n as u8),
            n if n <= u16::MAX as usize => {
                frame.push(mask_bit | 126);
                frame.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                frame.push(mask_bit | 127);
                frame.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        if self.role == Role::Client {
            let mut mask = [0u8; 4];
            extras::random::fill(&mut mask).map_err(|e| anyhow::anyhow!("no random mask: {e}"))?;
            frame.extend_from_slice(&mask);
            frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        } else {
            frame.extend_from_slice(payload);
        }
        self.io.inner.write_all(&frame).await?;
        self.io.inner.flush().await?;
        Ok(())
    }

    pub async fn send(&mut self, message: Message) -> Result<()> {
        ensure!(!self.closed, "the WebSocket is closed");
        match message {
            Message::Text(text) => self.write_frame(0x1, text.as_bytes()).await,
            Message::Binary(data) => self.write_frame(0x2, &data).await,
            Message::Ping(data) => {
                ensure!(data.len() <= 125, "a ping holds at most 125 bytes");
                self.write_frame(0x9, &data).await
            }
            Message::Pong(data) => {
                ensure!(data.len() <= 125, "a pong holds at most 125 bytes");
                self.write_frame(0xA, &data).await
            }
            Message::Close(reason) => {
                let mut payload = Vec::new();
                if let Some((code, text)) = reason {
                    payload.extend_from_slice(&code.to_be_bytes());
                    payload.extend_from_slice(text.as_bytes());
                    payload.truncate(125);
                }
                self.closed = true;
                self.write_frame(0x8, &payload).await
            }
        }
    }

    async fn read_frame(&mut self) -> Result<(bool, u8, Vec<u8>)> {
        let head = self.io.read_exact(2).await?;
        let fin = head[0] & 0x80 != 0;
        ensure!(head[0] & 0x70 == 0, "the WebSocket frame uses an extension that was not agreed");
        let opcode = head[0] & 0x0f;
        let masked = head[1] & 0x80 != 0;
        // Clients must mask, servers must not (RFC 6455 section 5.1).
        ensure!(masked == (self.role == Role::Server), "the WebSocket frame is masked the wrong way");
        let length = match head[1] & 0x7f {
            126 => u16::from_be_bytes(self.io.read_exact(2).await?.try_into().unwrap_or_default()) as u64,
            127 => u64::from_be_bytes(self.io.read_exact(8).await?.try_into().unwrap_or_default()),
            n => n as u64,
        };
        ensure!(length <= self.max_message as u64, "the WebSocket message is larger than {} bytes", self.max_message);
        if opcode >= 0x8 {
            ensure!(fin && length <= 125, "a WebSocket control frame is fragmented or too long");
        }
        let mask = if masked { Some(self.io.read_exact(4).await?) } else { None };
        let mut payload = self.io.read_exact(length as usize).await?;
        if let Some(mask) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        Ok((fin, opcode, payload))
    }

    /// Waits until a whole frame has arrived, so the next [`recv`](Self::recv) starts without waiting on the
    /// network for its first frame. Cancel-safe (unlike `recv`): a loop can `select!` on it and on messages to send.
    pub async fn wait_frame(&mut self) -> Result<()> {
        loop {
            let have = self.io.buffered();
            if let Some(need) = frame_length(have) {
                // Too large a frame is left for `recv` to refuse instead of being buffered.
                if have.len() as u64 >= need || need > self.max_message as u64 + 14 {
                    return Ok(());
                }
            }
            if self.io.fill().await? == 0 {
                bail!("the WebSocket connection closed");
            }
        }
    }

    /// The next message; pings are answered on the way, and `None` means the other side closed.
    pub async fn recv(&mut self) -> Result<Option<Message>> {
        let mut message: Option<(u8, Vec<u8>)> = None;
        loop {
            let (fin, opcode, payload) = match self.read_frame().await {
                Ok(frame) => frame,
                // After our close the other side may just hang up instead of answering.
                Err(error) if self.closed && error.downcast_ref::<std::io::Error>().is_some() => return Ok(None),
                Err(error) => return Err(error),
            };
            match opcode {
                0x8 => {
                    let reason = if payload.len() >= 2 {
                        let code = u16::from_be_bytes([payload[0], payload[1]]);
                        Some((code, String::from_utf8(payload[2..].to_vec()).context("the close reason is not UTF-8")?))
                    } else {
                        None
                    };
                    if !self.closed {
                        let echo = reason.as_ref().map(|(code, _)| (*code, String::new()));
                        let _ = self.send(Message::Close(echo)).await;
                    }
                    self.closed = true;
                    return Ok(Some(Message::Close(reason)));
                }
                0x9 => {
                    if !self.closed {
                        self.write_frame(0xA, &payload).await?;
                    }
                    return Ok(Some(Message::Ping(payload)));
                }
                0xA => return Ok(Some(Message::Pong(payload))),
                0x1 | 0x2 => {
                    ensure!(message.is_none(), "a new WebSocket message started before the last one ended");
                    message = Some((opcode, payload));
                }
                0x0 => {
                    let (_, data) =
                        message.as_mut().context("a WebSocket continuation came with nothing to continue")?;
                    ensure!(
                        data.len() + payload.len() <= self.max_message,
                        "the WebSocket message is larger than {} bytes",
                        self.max_message
                    );
                    data.extend_from_slice(&payload);
                }
                other => bail!("unknown WebSocket opcode {other}"),
            }
            if fin && let Some((opcode, data)) = message.take() {
                return Ok(Some(if opcode == 0x1 {
                    Message::Text(String::from_utf8(data).context("a WebSocket text message is not UTF-8")?)
                } else {
                    Message::Binary(data)
                }));
            }
        }
    }

    /// Sends a close and waits briefly for the answer.
    pub async fn close(&mut self, code: u16, reason: &str) -> Result<()> {
        if !self.closed {
            self.send(Message::Close(Some((code, reason.to_string())))).await?;
        }
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while let Ok(Some(message)) = self.recv().await {
                if matches!(message, Message::Close(_)) {
                    break;
                }
            }
        })
        .await;
        let _ = self.io.inner.shutdown().await;
        Ok(())
    }
}

/// The size of the frame starting `bytes` (header, mask and payload), once enough of its header is there to tell.
fn frame_length(bytes: &[u8]) -> Option<u64> {
    bytes.first()?;
    let b1 = *bytes.get(1)?;
    let mask = if b1 & 0x80 != 0 { 4 } else { 0 };
    let (extra, payload) = match b1 & 0x7f {
        126 => (2, u16::from_be_bytes(bytes.get(2..4)?.try_into().ok()?) as u64),
        127 => (8, u64::from_be_bytes(bytes.get(2..10)?.try_into().ok()?)),
        n => (0, n as u64),
    };
    Some((2 + extra + mask) as u64).map(|h| h.saturating_add(payload))
}

/// Opens a WebSocket to a `ws://` or `wss://` URL through the client.
pub async fn connect(client: &Client, url: &str, protocols: &[&str]) -> Result<WebSocket<Stream>> {
    connect_with(client, url, protocols, &[]).await
}

/// [`connect`] with extra request headers, such as a cookie or an authorization token. Headers that make the upgrade
/// itself are set by the stack and cannot be overridden.
pub async fn connect_with(
    client: &Client,
    url: &str,
    protocols: &[&str],
    headers: &[(String, String)],
) -> Result<WebSocket<Stream>> {
    Ok(connect_answer(client, url, protocols, headers).await?.0)
}

/// [`connect_with`], also returning the server's handshake headers (the agreed `sec-websocket-protocol`, cookies).
pub async fn connect_answer(
    client: &Client,
    url: &str,
    protocols: &[&str],
    headers: &[(String, String)],
) -> Result<(WebSocket<Stream>, Vec<(String, String)>)> {
    let mut url = url::Url::parse(url).with_context(|| format!("{url} is not a valid URL"))?;
    let http = match url.scheme() {
        "ws" => "http",
        "wss" => "https",
        other => bail!("a WebSocket URL starts with ws:// or wss://, not {other}://"),
    };
    url.set_scheme(http).map_err(|_| anyhow::anyhow!("the WebSocket URL cannot be used"))?;
    let mut key = [0u8; 16];
    extras::random::fill(&mut key).map_err(|e| anyhow::anyhow!("no random key: {e}"))?;
    let key = extras::encoding::base64(&key);
    let mut request = client
        .get(url.as_str())
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", &key);
    if !protocols.is_empty() {
        request = request.header("sec-websocket-protocol", &protocols.join(", "));
    }
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if !matches!(lower.as_str(), "connection" | "upgrade" | "sec-websocket-version" | "sec-websocket-key" | "host")
        {
            request = request.header(name, value);
        }
    }
    let response = request.send().await?;
    ensure!(response.status == 101, "the server refused the WebSocket (status {})", response.status);
    ensure!(response.headers.has_token("upgrade", "websocket"), "the server did not switch to WebSocket");
    ensure!(
        response.headers.get("sec-websocket-accept") == Some(accept_key(&key).as_str()),
        "the server's WebSocket answer does not match the key"
    );
    let answer = response.headers.0.clone();
    let io = response.upgrade()?;
    Ok((WebSocket::from_buffered(io, Role::Client), answer))
}

/// True when a request asks to become a WebSocket.
pub fn is_upgrade(request: &crate::http::Request) -> bool {
    let has = |name: &str, token: &str| {
        request.headers.get(name).is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
    };
    request.method == "GET" && has("upgrade", "websocket") && has("connection", "upgrade")
}

/// The `101 Switching Protocols` answer to a WebSocket request, or why it cannot be given.
pub fn handshake(request: &crate::http::Request, protocol: Option<&str>) -> Result<Vec<u8>> {
    ensure!(is_upgrade(request), "the request does not ask for a WebSocket");
    ensure!(
        request.headers.get("sec-websocket-version").map(|v| v.trim()) == Some("13"),
        "only WebSocket version 13 is spoken"
    );
    let key = request.headers.get("sec-websocket-key").context("the WebSocket request has no key")?;
    ensure!(extras::encoding::base64_decode(key.trim()).is_ok_and(|k| k.len() == 16), "the WebSocket key is malformed");
    let mut head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {}\r\n",
        accept_key(key)
    );
    if let Some(protocol) = protocol.filter(|p| !p.contains(['\r', '\n'])) {
        head.push_str(&format!("sec-websocket-protocol: {protocol}\r\n"));
    }
    head.push_str("\r\n");
    Ok(head.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_accept_key_matches_the_rfc_example() {
        assert_eq!(accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }
}
