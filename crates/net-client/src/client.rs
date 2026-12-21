//! Cascade's own HTTP/1.1 client. Every request is checked by the policy, connections come from [`crate::connect`]
//! (Happy Eyeballs, the firewall, a proxy, TLS), and idle connections are kept per host and reused while they stay
//! open. Bodies are framed by length, by chunks or by the connection closing, and can be read whole (with a limit) or
//! piece by piece, decompressed from gzip or deflate on the way. Redirects are followed only on the same origin.

use crate::connect::{self, Options as ConnectOptions};
use crate::stream::{Buffered, Stream};
use crate::{Destination, Policy, check_url};
use anyhow::{Context, Result, bail, ensure};
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use url::Url;

const MAX_HEAD: usize = 64 * 1024;
const MAX_HEADERS: usize = 128;
const PIECE: usize = 64 * 1024;

#[derive(Clone)]
pub struct Options {
    pub connect: ConnectOptions,
    /// How long one read may wait.
    pub read_timeout: Duration,
    /// How long an idle connection is kept for reuse.
    pub idle_timeout: Duration,
    pub max_idle_per_host: usize,
    pub user_agent: String,
    /// Ask for gzip or deflate and decode it.
    pub decompress: bool,
    /// Same-origin redirects followed for GET and HEAD.
    pub redirects: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            connect: ConnectOptions::default(),
            read_timeout: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(60),
            max_idle_per_host: 8,
            user_agent: concat!("cascade/", env!("CARGO_PKG_VERSION")).into(),
            decompress: true,
            redirects: 4,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Key {
    scheme: String,
    host: String,
    port: u16,
}

struct Idle {
    conn: Buffered<Stream>,
    since: Instant,
}

struct Inner {
    policy: Policy,
    destination: Destination,
    options: Options,
    pool: Mutex<HashMap<Key, Vec<Idle>>>,
}

/// A client for one destination (public, loopback or local network) under one policy. Cloning it shares the pool.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

/// Response headers, names in lower case and in the order they came.
#[derive(Debug, Clone, Default)]
pub struct Headers(pub Vec<(String, String)>);

impl Headers {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.0.iter().filter(move |(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    /// True when the comma-separated header `name` lists `token`.
    pub fn has_token(&self, name: &str, token: &str) -> bool {
        self.get_all(name).flat_map(|v| v.split(',')).any(|t| t.trim().eq_ignore_ascii_case(token))
    }
}

pub struct Request {
    pub method: String,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub timeout: Option<Duration>,
}

pub struct RequestBuilder {
    client: Client,
    request: Result<Request>,
}

impl RequestBuilder {
    pub fn header(mut self, name: &str, value: &str) -> Self {
        if let Ok(request) = &mut self.request {
            if name.contains(['\r', '\n', ':']) || value.contains(['\r', '\n']) {
                self.request = Err(anyhow::anyhow!("header {name} has characters a header cannot hold"));
            } else {
                request.headers.push((name.to_ascii_lowercase(), value.to_string()));
            }
        }
        self
    }

    pub fn bearer(self, token: &str) -> Self {
        let token = token.trim().to_string();
        self.header("authorization", &format!("Bearer {token}"))
    }

    pub fn basic(self, user: &str, password: &str) -> Self {
        let encoded = extras::encoding::base64(format!("{user}:{password}").as_bytes());
        self.header("authorization", &format!("Basic {encoded}"))
    }

    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        if let Ok(request) = &mut self.request {
            request.body = body.into();
        }
        self
    }

    pub fn json(self, value: &serde_json::Value) -> Self {
        let bytes = serde_json::to_vec(value).unwrap_or_default();
        self.header("content-type", "application/json").body(bytes)
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        if let Ok(request) = &mut self.request {
            request.timeout = Some(timeout);
        }
        self
    }

    pub async fn send(self) -> Result<Response> {
        let request = self.request?;
        self.client.execute(request).await
    }
}

impl Client {
    pub fn new(policy: Policy, destination: Destination, options: Options) -> Self {
        Self { inner: Arc::new(Inner { policy, destination, options, pool: Mutex::new(HashMap::new()) }) }
    }

    pub fn options(&self) -> &Options {
        &self.inner.options
    }

    pub fn request(&self, method: &str, url: &str) -> RequestBuilder {
        let request = Url::parse(url).with_context(|| format!("{url} is not a valid URL")).and_then(|url| {
            ensure!(
                !method.is_empty() && method.bytes().all(|b| b.is_ascii_uppercase()),
                "{method} is not an HTTP method"
            );
            Ok(Request { method: method.to_string(), url, headers: Vec::new(), body: Vec::new(), timeout: None })
        });
        RequestBuilder { client: self.clone(), request }
    }

    pub fn get(&self, url: &str) -> RequestBuilder {
        self.request("GET", url)
    }

    pub fn post(&self, url: &str) -> RequestBuilder {
        self.request("POST", url)
    }

    /// How many idle connections the pool holds now.
    pub fn idle(&self) -> usize {
        self.inner.pool.lock().unwrap_or_else(|e| e.into_inner()).values().map(Vec::len).sum()
    }

    /// Opens a fresh connection the policy allows to the URL's host (used by WebSocket and by callers that speak
    /// their own protocol after connecting).
    pub async fn open(&self, url: &Url) -> Result<Stream> {
        check_url(&self.inner.policy, url, self.inner.destination)?;
        let host = url.host_str().context("the URL has no host")?;
        let port = url.port_or_known_default().context("the URL has no port")?;
        connect::open(url.scheme(), host, port, self.inner.destination, &self.inner.options.connect).await
    }

    pub async fn execute(&self, mut request: Request) -> Result<Response> {
        let mut left = self.inner.options.redirects;
        loop {
            let response = self.once(&request).await?;
            let follow = matches!(response.status, 301 | 302 | 303 | 307 | 308)
                && matches!(request.method.as_str(), "GET" | "HEAD")
                && left > 0;
            let Some(location) = response.headers.get("location").filter(|_| follow) else { return Ok(response) };
            let next = request.url.join(location).context("the redirect points to an invalid URL")?;
            if next.origin() != request.url.origin() {
                bail!(
                    "{} redirects to another site ({}); Cascade does not follow redirects across sites",
                    request.url,
                    next.host_str().unwrap_or_default()
                );
            }
            response.discard().await;
            left -= 1;
            request.url = next;
        }
    }

    fn take_idle(&self, key: &Key) -> Option<Buffered<Stream>> {
        let mut pool = self.inner.pool.lock().unwrap_or_else(|e| e.into_inner());
        let list = pool.get_mut(key)?;
        while let Some(mut idle) = list.pop() {
            if idle.since.elapsed() < self.inner.options.idle_timeout
                && idle.conn.buffered().is_empty()
                && !idle.conn.inner.is_stale()
            {
                return Some(idle.conn);
            }
        }
        None
    }

    fn put_idle(&self, key: Key, conn: Buffered<Stream>) {
        let mut pool = self.inner.pool.lock().unwrap_or_else(|e| e.into_inner());
        let list = pool.entry(key).or_default();
        list.retain(|i| i.since.elapsed() < self.inner.options.idle_timeout);
        if list.len() < self.inner.options.max_idle_per_host {
            list.push(Idle { conn, since: Instant::now() });
        }
    }

    async fn once(&self, request: &Request) -> Result<Response> {
        let url = &request.url;
        check_url(&self.inner.policy, url, self.inner.destination)?;
        let host = url.host_str().context("the URL has no host")?.to_string();
        let port = url.port_or_known_default().context("the URL has no port")?;
        let key = Key { scheme: url.scheme().to_string(), host: host.clone(), port };
        let head = self.head_bytes(request, &host, port);
        let timeout = request.timeout.unwrap_or(self.inner.options.read_timeout);
        // A reused connection may have been closed by the server a moment ago; then the request is tried once more
        // on a new one. Only for methods that are safe to repeat.
        let repeatable = matches!(request.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "PUT" | "DELETE");
        if let Some(conn) = self.take_idle(&key) {
            match self.exchange(conn, &head, request, timeout, key.clone()).await {
                Ok(response) => return Ok(response),
                Err(error) if !repeatable => return Err(error),
                Err(_) => {}
            }
        }
        let stream = self.open(url).await?;
        self.exchange(Buffered::new(stream), &head, request, timeout, key).await
    }

    fn head_bytes(&self, request: &Request, host: &str, port: u16) -> Vec<u8> {
        let url = &request.url;
        let mut target = url.path().to_string();
        if let Some(query) = url.query() {
            target.push('?');
            target.push_str(query);
        }
        // `Url::port` is empty when the port is the scheme's default.
        let authority = if url.port().is_none() { host.to_string() } else { format!("{host}:{port}") };
        let mut head = format!("{} {target} HTTP/1.1\r\nhost: {authority}\r\n", request.method);
        let has = |name: &str| request.headers.iter().any(|(k, _)| k == name);
        if !has("user-agent") {
            head.push_str(&format!("user-agent: {}\r\n", self.inner.options.user_agent));
        }
        if !has("accept") {
            head.push_str("accept: */*\r\n");
        }
        if self.inner.options.decompress && !has("accept-encoding") {
            head.push_str("accept-encoding: gzip, deflate\r\n");
        }
        if !request.body.is_empty() || matches!(request.method.as_str(), "POST" | "PUT" | "PATCH") {
            head.push_str(&format!("content-length: {}\r\n", request.body.len()));
        }
        for (name, value) in &request.headers {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        head.into_bytes()
    }

    async fn exchange(
        &self,
        mut conn: Buffered<Stream>,
        head: &[u8],
        request: &Request,
        timeout: Duration,
        key: Key,
    ) -> Result<Response> {
        let write = async {
            conn.inner.write_all(head).await?;
            if !request.body.is_empty() {
                conn.inner.write_all(&request.body).await?;
            }
            conn.inner.flush().await
        };
        tokio::time::timeout(timeout, write).await.context("sending the request took too long")??;
        let (status, reason, headers) = loop {
            let raw = tokio::time::timeout(timeout, conn.read_until(b"\r\n\r\n", MAX_HEAD))
                .await
                .context("the server did not answer in time")??;
            let parsed = parse_head(&raw)?;
            // 100 Continue and other interim answers come before the real one.
            if (100..200).contains(&parsed.0) && parsed.0 != 101 {
                continue;
            }
            break parsed;
        };
        let no_body = request.method == "HEAD" || status == 204 || status == 304 || (100..200).contains(&status);
        let framing = if no_body {
            Framing::Done
        } else if headers.has_token("transfer-encoding", "chunked") {
            Framing::Chunked { left: 0, started: false }
        } else if let Some(length) = headers.get("content-length") {
            let length: u64 = length.trim().parse().context("the server sent an invalid content length")?;
            if length == 0 { Framing::Done } else { Framing::Length(length) }
        } else {
            Framing::Close
        };
        let reusable = !matches!(framing, Framing::Close) && !headers.has_token("connection", "close") && status != 101;
        let decoder = if no_body || !self.inner.options.decompress {
            Decoder::None
        } else {
            match headers.get("content-encoding").map(|v| v.trim().to_ascii_lowercase()) {
                Some(e) if e == "gzip" || e == "x-gzip" => {
                    Decoder::Gzip(Box::new(extras::flate::write::GzDecoder::new(Vec::new())))
                }
                Some(e) if e == "deflate" => {
                    Decoder::Deflate(Box::new(extras::flate::write::ZlibDecoder::new(Vec::new())))
                }
                Some(e) if e == "identity" => Decoder::None,
                None => Decoder::None,
                Some(other) => bail!("the server answered in an encoding this client does not read: {other}"),
            }
        };
        let body = Body { conn: Some(conn), framing, decoder, timeout, home: reusable.then(|| (self.clone(), key)) };
        let mut response = Response { status, reason, headers, body };
        if matches!(response.body.framing, Framing::Done) {
            response.body.finish();
        }
        Ok(response)
    }
}

fn parse_head(raw: &[u8]) -> Result<(u16, String, Headers)> {
    let text = std::str::from_utf8(raw).context("the response head is not text")?;
    let mut lines = text.split("\r\n");
    let line = lines.next().context("the response is empty")?;
    let mut parts = line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    ensure!(version.starts_with("HTTP/1."), "the server does not speak HTTP/1.1");
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .filter(|s| (100..600).contains(s))
        .context("the response has no valid status")?;
    let reason = parts.next().unwrap_or_default().to_string();
    let mut headers = Vec::new();
    for line in lines.filter(|l| !l.is_empty()) {
        ensure!(headers.len() < MAX_HEADERS, "the response has too many headers");
        let (name, value) = line.split_once(':').context("the response has a malformed header")?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
    }
    Ok((status, reason, Headers(headers)))
}

enum Framing {
    Length(u64),
    Chunked { left: u64, started: bool },
    Close,
    Done,
}

enum Decoder {
    None,
    Gzip(Box<extras::flate::write::GzDecoder<Vec<u8>>>),
    Deflate(Box<extras::flate::write::ZlibDecoder<Vec<u8>>>),
}

impl Decoder {
    fn feed(&mut self, data: Vec<u8>) -> Result<Vec<u8>> {
        Ok(match self {
            Self::None => data,
            Self::Gzip(d) => {
                d.write_all(&data).context("the gzip body is damaged")?;
                std::mem::take(d.get_mut())
            }
            Self::Deflate(d) => {
                d.write_all(&data).context("the deflate body is damaged")?;
                std::mem::take(d.get_mut())
            }
        })
    }

    fn end(&mut self) -> Result<Vec<u8>> {
        Ok(match self {
            Self::None => Vec::new(),
            Self::Gzip(d) => {
                d.try_finish().context("the gzip body is cut short")?;
                std::mem::take(d.get_mut())
            }
            Self::Deflate(d) => {
                d.try_finish().context("the deflate body is cut short")?;
                std::mem::take(d.get_mut())
            }
        })
    }
}

pub struct Body {
    conn: Option<Buffered<Stream>>,
    framing: Framing,
    decoder: Decoder,
    timeout: Duration,
    /// Where the connection goes back once the body is read, when it can be reused.
    home: Option<(Client, Key)>,
}

impl Body {
    fn finish(&mut self) {
        self.framing = Framing::Done;
        if let Some((client, key)) = self.home.take()
            && let Some(conn) = self.conn.take()
        {
            client.put_idle(key, conn);
        }
    }

    async fn raw_piece(&mut self) -> Result<Option<Vec<u8>>> {
        let timeout = self.timeout;
        let Some(conn) = self.conn.as_mut() else { return Ok(None) };
        let framing = &mut self.framing;
        let read = async {
            match framing {
                Framing::Done => Ok::<_, anyhow::Error>(None),
                Framing::Length(left) => {
                    let piece = conn.read_some((*left).min(PIECE as u64) as usize).await?;
                    ensure!(!piece.is_empty(), "the connection closed before the whole body came");
                    *left -= piece.len() as u64;
                    Ok(Some((piece, *left == 0)))
                }
                Framing::Close => {
                    let piece = conn.read_some(PIECE).await?;
                    let done = piece.is_empty();
                    Ok(Some((piece, done)))
                }
                Framing::Chunked { left, started } => {
                    if *left == 0 {
                        if *started {
                            let end = conn.read_exact(2).await?;
                            ensure!(end == b"\r\n", "a chunk did not end where its size said");
                        }
                        *started = true;
                        let line = conn.read_until(b"\r\n", 1024).await?;
                        let text = std::str::from_utf8(&line[..line.len() - 2]).context("a chunk size is not text")?;
                        let size = text.split(';').next().unwrap_or_default().trim();
                        *left = u64::from_str_radix(size, 16).context("a chunk size is not a number")?;
                        if *left == 0 {
                            // Trailers end with an empty line.
                            loop {
                                let trailer = conn.read_until(b"\r\n", 8 * 1024).await?;
                                if trailer == b"\r\n" {
                                    break;
                                }
                            }
                            return Ok(Some((Vec::new(), true)));
                        }
                    }
                    let piece = conn.read_some((*left).min(PIECE as u64) as usize).await?;
                    ensure!(!piece.is_empty(), "the connection closed in the middle of a chunk");
                    *left -= piece.len() as u64;
                    Ok(Some((piece, false)))
                }
            }
        };
        let result = tokio::time::timeout(timeout, read).await.context("the server stopped sending")?;
        match result? {
            None => Ok(None),
            Some((piece, done)) => {
                if done {
                    if matches!(self.framing, Framing::Close) {
                        self.home = None;
                    }
                    self.finish();
                }
                Ok(Some(piece))
            }
        }
    }

    /// The next piece of the (decoded) body; `None` when it has all been read.
    pub async fn chunk(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            match self.raw_piece().await? {
                None => {
                    let rest = self.decoder.end()?;
                    self.decoder = Decoder::None;
                    return Ok((!rest.is_empty()).then_some(rest));
                }
                Some(piece) => {
                    let out = self.decoder.feed(piece)?;
                    if !out.is_empty() {
                        return Ok(Some(out));
                    }
                }
            }
        }
    }

    /// The whole body, refusing more than `limit` bytes after decoding.
    pub async fn bytes(&mut self, limit: usize) -> Result<Vec<u8>> {
        let expected = match self.framing {
            Framing::Length(length) => usize::try_from(length).map_or(0, |length| length.min(limit).min(16 << 20)),
            _ => 0,
        };
        let mut out = Vec::new();
        while let Some(piece) = self.chunk().await? {
            ensure!(out.len() + piece.len() <= limit, "the response is larger than the {limit} byte limit");
            if out.is_empty() && piece.len() >= expected {
                out = piece;
                continue;
            }
            out.reserve(expected.saturating_sub(out.len()));
            out.extend_from_slice(&piece);
        }
        Ok(out)
    }
}

pub struct Response {
    pub status: u16,
    pub reason: String,
    pub headers: Headers,
    pub body: Body,
}

impl Response {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub async fn bytes(mut self, limit: usize) -> Result<Vec<u8>> {
        self.body.bytes(limit).await
    }

    pub async fn text(self, limit: usize) -> Result<String> {
        String::from_utf8(self.bytes(limit).await?).context("the response is not UTF-8 text")
    }

    pub async fn json(self, limit: usize) -> Result<serde_json::Value> {
        serde_json::from_slice(&self.bytes(limit).await?).context("the response is not valid JSON")
    }

    /// Fails with the status and the start of the body unless the status is 2xx.
    pub async fn success(self) -> Result<Self> {
        if self.is_success() {
            return Ok(self);
        }
        let status = self.status;
        let reason = self.reason.clone();
        let body = self.bytes(4096).await.unwrap_or_default();
        let text = String::from_utf8_lossy(&body);
        let text = text.trim();
        if text.is_empty() {
            bail!("the request failed with {status} {reason}");
        }
        bail!("the request failed with {status} {reason}: {}", text.chars().take(600).collect::<String>())
    }

    /// Reads and drops a small body so the connection can be reused; a large one closes the connection instead.
    pub async fn discard(mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(2), self.body.bytes(64 * 1024)).await;
    }

    /// The connection after a `101 Switching Protocols` answer, for WebSocket.
    pub fn upgrade(mut self) -> Result<Buffered<Stream>> {
        ensure!(self.status == 101, "the server did not switch protocols (status {})", self.status);
        self.body.home = None;
        self.body.conn.take().context("the connection is gone")
    }
}
