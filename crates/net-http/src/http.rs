//! A small, bounded HTTP/1.1 request parser and response writer for Cascade's local servers (SE, the API gateway,
//! sign-in callbacks, and [`crate::server`]). Every response carries a strict content security policy and no-store
//! caching unless a server replaces those headers on purpose.

use anyhow::{Context, Result, ensure};
use std::collections::HashMap;
use tokio::io::AsyncReadExt;

pub fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub struct Request {
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    pub cookies: HashMap<String, String>,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

pub fn from_parts<'a>(
    method: &str,
    target: &str,
    headers: impl IntoIterator<Item = (&'a str, &'a str)>,
    body: Vec<u8>,
    max_body: usize,
) -> Result<Request> {
    ensure!(body.len() <= max_body, "request body too large");
    let mut head = format!("{method} {target} HTTP/1.1\r\n");
    for (name, value) in headers {
        ensure!(!value.contains(['\r', '\n']), "malformed header value");
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    let mut request = parse_head(&head)?;
    request.body = body;
    Ok(request)
}

const SECURITY_HEADERS: &[(&str, &str)] = &[
    ("cache-control", "no-store"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("x-frame-options", "DENY"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    ("permissions-policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()"),
    (
        "content-security-policy",
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    ),
];

/// The methods the local servers accept unless a server asks for more.
pub const DEFAULT_METHODS: &[&str] = &["GET", "POST", "HEAD"];

pub fn parse_head(head: &str) -> Result<Request> {
    parse_head_with(head, DEFAULT_METHODS)
}

/// Like [`parse_head`], accepting the given methods.
pub fn parse_head_with(head: &str, methods: &[&str]) -> Result<Request> {
    let mut lines = head.split("\r\n");
    let line = lines.next().context("empty request")?;
    let mut parts = line.split(' ');
    let method = parts.next().context("no method")?.to_string();
    let target = parts.next().context("no target")?;
    let version = parts.next().context("no version")?;
    ensure!(parts.next().is_none() && matches!(version, "HTTP/1.1" | "HTTP/1.0"), "malformed request line");
    ensure!(methods.contains(&method.as_str()), "method not allowed");
    ensure!(
        target.starts_with('/')
            && target.len() <= 4096
            && !target.contains("..")
            && target.bytes().all(|b| b > 0x20 && b < 0x7f),
        "malformed target"
    );
    let url = url::Url::parse(&format!("http://local.invalid{target}")).context("malformed target")?;
    let mut headers = HashMap::new();
    for header in lines.filter(|l| !l.is_empty()) {
        ensure!(headers.len() < 48, "too many headers");
        let (name, value) = header.split_once(':').context("malformed header")?;
        ensure!(
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "malformed header name"
        );
        let name = name.to_ascii_lowercase();
        ensure!(!(name == "content-length" && headers.contains_key("content-length")), "duplicate content length");
        ensure!(name != "transfer-encoding", "chunked bodies are not accepted");
        headers.insert(name, value.trim().to_string());
    }
    let mut cookies = HashMap::new();
    if let Some(raw) = headers.get("cookie") {
        for pair in raw.split(';').take(32) {
            if let Some((k, v)) = pair.trim().split_once('=') {
                cookies.insert(k.to_string(), v.to_string());
            }
        }
    }
    let query = url.query_pairs().take(32).map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    Ok(Request { method, path: url.path().to_string(), query, cookies, headers, body: Vec::new() })
}

pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub cookies: Vec<String>,
    pub location: Option<String>,
    /// More headers; one with the name of a security header replaces it.
    pub extra: Vec<(String, String)>,
}

impl Response {
    pub fn new(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self { status, content_type, body: body.into(), cookies: Vec::new(), location: None, extra: Vec::new() }
    }

    pub fn text(status: u16, body: &str) -> Self {
        Self::new(status, "text/plain; charset=utf-8", body.as_bytes().to_vec())
    }

    pub fn json(status: u16, value: &serde_json::Value) -> Self {
        Self::new(status, "application/json", serde_json::to_vec(value).unwrap_or_default())
    }

    /// Adds a header (CR and LF are dropped, so a value cannot start another header).
    pub fn header(mut self, name: &str, value: &str) -> Self {
        let clean = |s: &str| s.chars().filter(|c| *c != '\r' && *c != '\n').collect::<String>();
        self.extra.push((clean(name).to_ascii_lowercase(), clean(value)));
        self
    }

    pub fn headers(&self) -> Vec<(&str, String)> {
        let mut out: Vec<(&str, String)> = vec![("content-type", self.content_type.to_string())];
        out.extend(
            SECURITY_HEADERS
                .iter()
                .filter(|(k, _)| !self.extra.iter().any(|(name, _)| name == k))
                .map(|(k, v)| (*k, v.to_string())),
        );
        if let Some(location) = &self.location {
            out.push(("location", location.clone()));
        }
        out.extend(self.cookies.iter().map(|c| ("set-cookie", c.clone())));
        out.extend(self.extra.iter().map(|(k, v)| (k.as_str(), v.clone())));
        out
    }

    pub fn encode(&self, head_only: bool) -> Vec<u8> {
        self.encode_with(head_only, false)
    }

    /// The response as bytes; with `keep_alive` the connection stays open for the next request.
    pub fn encode_with(&self, head_only: bool, keep_alive: bool) -> Vec<u8> {
        let reason = match self.status {
            101 => "Switching Protocols",
            200 => "OK",
            201 => "Created",
            204 => "No Content",
            206 => "Partial Content",
            301 => "Moved Permanently",
            302 => "Found",
            304 => "Not Modified",
            307 => "Temporary Redirect",
            308 => "Permanent Redirect",
            303 => "See Other",
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            408 => "Request Timeout",
            411 => "Length Required",
            413 => "Payload Too Large",
            431 => "Request Header Fields Too Large",
            429 => "Too Many Requests",
            401 => "Unauthorized",
            500 => "Internal Server Error",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            _ => "Error",
        };
        let connection = if keep_alive { "keep-alive" } else { "close" };
        let mut head = format!(
            "HTTP/1.1 {} {reason}\r\ncontent-length: {}\r\nconnection: {connection}\r\n",
            self.status,
            self.body.len()
        );
        for (name, value) in self.headers() {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        if !head_only {
            out.extend_from_slice(&self.body);
        }
        out
    }
}

/// Reads one request from a plain or TLS connection.
pub async fn read_request<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    max_head: usize,
    max_body: usize,
) -> Result<Request> {
    let mut buffer = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        let read = stream.read(&mut chunk).await?;
        ensure!(read > 0, "connection closed");
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        ensure!(buffer.len() <= max_head, "request head too large");
    };
    let head = std::str::from_utf8(&buffer[..head_end]).context("request head is not UTF-8")?;
    let mut request = parse_head(head)?;
    let length: usize = request.headers.get("content-length").map(|v| v.parse().unwrap_or(usize::MAX)).unwrap_or(0);
    ensure!(length <= max_body, "request body too large");
    let mut body = buffer[head_end + 4..].to_vec();
    while body.len() < length {
        let read = stream.read(&mut chunk).await?;
        ensure!(read > 0, "connection closed");
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(length);
    request.body = body;
    Ok(request)
}
