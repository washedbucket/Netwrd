//! The part of reqwest's interface Cascade's crates use, on Cascade's own HTTP/1.1 client ([`crate::client`]): a
//! `Client` with `get`/`post`/`request`, a request builder with headers, bearer and basic auth, query, form, JSON,
//! multipart and timeouts, and a `Response` with status, headers, text, bytes, JSON and a byte stream. It lets the
//! crates drop reqwest (and hyper, h2 and their tree) without rewriting every call site.
//!
//! Differences from reqwest, on purpose: HTTP/1.1 only (every API Cascade talks to speaks it); redirects are not
//! followed (callers see the 3xx); query and form structs are written in field-name order; a timeout bounds each read rather than the whole
//! exchange, so long streamed answers are not cut off while they still flow.
//! Header names, values and maps, with the constants Cascade's crates use.
//! `multipart/form-data` bodies.

use crate::client::{self, Options};
use crate::{Destination, Policy};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::borrow::Cow;
use std::fmt;
use std::time::Duration;

pub use url::Url;

/// An error from building, sending or reading a request.
pub struct Error {
    inner: anyhow::Error,
    timeout: bool,
}

impl Error {
    fn new(inner: anyhow::Error) -> Self {
        let text = format!("{inner:#}");
        let timeout = text.contains("took too long") || text.contains("in time") || text.contains("took longer");
        Self { inner, timeout }
    }

    pub fn is_timeout(&self) -> bool {
        self.timeout
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#}", self.inner)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#}", self.inner)
    }
}

impl std::error::Error for Error {}

impl From<anyhow::Error> for Error {
    fn from(inner: anyhow::Error) -> Self {
        Self::new(inner)
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// An HTTP status code.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StatusCode(u16);

impl StatusCode {
    pub const CONTINUE: Self = Self(100);
    pub const SWITCHING_PROTOCOLS: Self = Self(101);
    pub const OK: Self = Self(200);
    pub const CREATED: Self = Self(201);
    pub const ACCEPTED: Self = Self(202);
    pub const NO_CONTENT: Self = Self(204);
    pub const PARTIAL_CONTENT: Self = Self(206);
    pub const MOVED_PERMANENTLY: Self = Self(301);
    pub const FOUND: Self = Self(302);
    pub const NOT_MODIFIED: Self = Self(304);
    pub const BAD_REQUEST: Self = Self(400);
    pub const UNAUTHORIZED: Self = Self(401);
    pub const PAYMENT_REQUIRED: Self = Self(402);
    pub const FORBIDDEN: Self = Self(403);
    pub const NOT_FOUND: Self = Self(404);
    pub const METHOD_NOT_ALLOWED: Self = Self(405);
    pub const CONFLICT: Self = Self(409);
    pub const GONE: Self = Self(410);
    pub const PAYLOAD_TOO_LARGE: Self = Self(413);
    pub const RANGE_NOT_SATISFIABLE: Self = Self(416);
    pub const UNPROCESSABLE_ENTITY: Self = Self(422);
    pub const TOO_MANY_REQUESTS: Self = Self(429);
    pub const INTERNAL_SERVER_ERROR: Self = Self(500);
    pub const BAD_GATEWAY: Self = Self(502);
    pub const SERVICE_UNAVAILABLE: Self = Self(503);
    pub const GATEWAY_TIMEOUT: Self = Self(504);

    pub fn from_u16(code: u16) -> Result<Self> {
        if (100..1000).contains(&code) {
            Ok(Self(code))
        } else {
            Err(anyhow::anyhow!("{code} is not an HTTP status").into())
        }
    }

    pub fn as_u16(&self) -> u16 {
        self.0
    }
    pub fn is_informational(&self) -> bool {
        (100..200).contains(&self.0)
    }
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.0)
    }
    pub fn is_redirection(&self) -> bool {
        (300..400).contains(&self.0)
    }
    pub fn is_client_error(&self) -> bool {
        (400..500).contains(&self.0)
    }
    pub fn is_server_error(&self) -> bool {
        (500..600).contains(&self.0)
    }

    pub fn canonical_reason(&self) -> Option<&'static str> {
        Some(match self.0 {
            100 => "Continue",
            101 => "Switching Protocols",
            200 => "OK",
            201 => "Created",
            202 => "Accepted",
            204 => "No Content",
            206 => "Partial Content",
            301 => "Moved Permanently",
            302 => "Found",
            303 => "See Other",
            304 => "Not Modified",
            307 => "Temporary Redirect",
            308 => "Permanent Redirect",
            400 => "Bad Request",
            401 => "Unauthorized",
            402 => "Payment Required",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            408 => "Request Timeout",
            409 => "Conflict",
            410 => "Gone",
            413 => "Payload Too Large",
            416 => "Range Not Satisfiable",
            415 => "Unsupported Media Type",
            422 => "Unprocessable Entity",
            429 => "Too Many Requests",
            500 => "Internal Server Error",
            501 => "Not Implemented",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            _ => return None,
        })
    }
}

impl fmt::Display for StatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.canonical_reason() {
            Some(reason) => write!(f, "{} {reason}", self.0),
            None => write!(f, "{}", self.0),
        }
    }
}

impl fmt::Debug for StatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl PartialEq<u16> for StatusCode {
    fn eq(&self, other: &u16) -> bool {
        self.0 == *other
    }
}

impl From<StatusCode> for u16 {
    fn from(status: StatusCode) -> u16 {
        status.0
    }
}

/// An HTTP method.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Method(Cow<'static, str>);

impl Method {
    pub const GET: Self = Self(Cow::Borrowed("GET"));
    pub const POST: Self = Self(Cow::Borrowed("POST"));
    pub const PUT: Self = Self(Cow::Borrowed("PUT"));
    pub const DELETE: Self = Self(Cow::Borrowed("DELETE"));
    pub const PATCH: Self = Self(Cow::Borrowed("PATCH"));
    pub const HEAD: Self = Self(Cow::Borrowed("HEAD"));
    pub const OPTIONS: Self = Self(Cow::Borrowed("OPTIONS"));

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_alphabetic) {
            return Err(anyhow::anyhow!("{} is not an HTTP method", String::from_utf8_lossy(bytes)).into());
        }
        Ok(Self(Cow::Owned(String::from_utf8_lossy(bytes).to_ascii_uppercase())))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::str::FromStr for Method {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self> {
        Self::from_bytes(text.as_bytes())
    }
}

pub mod header {
    use super::{Error, Result};
    use std::borrow::Cow;
    use std::fmt;

    /// A header name, kept in lower case.
    #[derive(Clone, PartialEq, Eq, Hash)]
    pub struct HeaderName(pub Cow<'static, str>);

    impl HeaderName {
        pub const fn from_static(name: &'static str) -> Self {
            Self(Cow::Borrowed(name))
        }

        pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
            let text = std::str::from_utf8(bytes).map_err(|e| Error::from(anyhow::Error::new(e)))?;
            if text.is_empty() || text.bytes().any(|b| !(b.is_ascii_graphic()) || b == b':') {
                return Err(anyhow::anyhow!("{text} is not a header name").into());
            }
            Ok(Self(Cow::Owned(text.to_ascii_lowercase())))
        }

        pub fn as_str(&self) -> &str {
            &self.0
        }
    }

    impl fmt::Display for HeaderName {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl fmt::Debug for HeaderName {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl std::str::FromStr for HeaderName {
        type Err = Error;
        fn from_str(text: &str) -> Result<Self> {
            Self::from_bytes(text.as_bytes())
        }
    }

    /// A header value: visible ASCII or any UTF-8 without line breaks.
    #[derive(Clone, PartialEq, Eq, Hash)]
    pub struct HeaderValue(pub String, pub bool);

    impl HeaderValue {
        #[allow(clippy::should_implement_trait)]
        pub fn from_str(text: &str) -> Result<Self> {
            if text.contains(['\r', '\n', '\0']) {
                return Err(anyhow::anyhow!("a header value cannot hold line breaks").into());
            }
            Ok(Self(text.to_string(), false))
        }

        pub fn from_static(text: &'static str) -> Self {
            Self(text.to_string(), false)
        }

        pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
            Self::from_str(&String::from_utf8_lossy(bytes))
        }

        /// The value as text; reqwest refuses anything but visible ASCII here, and so does this.
        pub fn to_str(&self) -> Result<&str> {
            if self.0.bytes().all(|b| b == b'\t' || (32..127).contains(&b)) {
                Ok(&self.0)
            } else {
                Err(anyhow::anyhow!("the header value is not visible ASCII").into())
            }
        }

        pub fn as_bytes(&self) -> &[u8] {
            self.0.as_bytes()
        }
        pub fn len(&self) -> usize {
            self.0.len()
        }
        pub fn is_empty(&self) -> bool {
            self.0.is_empty()
        }
        pub fn set_sensitive(&mut self, sensitive: bool) {
            self.1 = sensitive;
        }
        pub fn is_sensitive(&self) -> bool {
            self.1
        }
    }

    impl fmt::Debug for HeaderValue {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            if self.1 { f.write_str("Sensitive") } else { write!(f, "{:?}", self.0) }
        }
    }

    impl TryFrom<&str> for HeaderValue {
        type Error = Error;
        fn try_from(text: &str) -> Result<Self> {
            Self::from_str(text)
        }
    }

    impl TryFrom<String> for HeaderValue {
        type Error = Error;
        fn try_from(text: String) -> Result<Self> {
            Self::from_str(&text)
        }
    }

    /// Anything that names a header: a name, or text.
    pub trait AsHeaderName {
        fn header_name(&self) -> Cow<'_, str>;
    }

    impl AsHeaderName for HeaderName {
        fn header_name(&self) -> Cow<'_, str> {
            Cow::Borrowed(&self.0)
        }
    }
    impl AsHeaderName for &HeaderName {
        fn header_name(&self) -> Cow<'_, str> {
            Cow::Borrowed(&self.0)
        }
    }
    impl AsHeaderName for &str {
        fn header_name(&self) -> Cow<'_, str> {
            Cow::Owned(self.to_ascii_lowercase())
        }
    }
    impl AsHeaderName for String {
        fn header_name(&self) -> Cow<'_, str> {
            Cow::Owned(self.to_ascii_lowercase())
        }
    }
    impl AsHeaderName for &String {
        fn header_name(&self) -> Cow<'_, str> {
            Cow::Owned(self.to_ascii_lowercase())
        }
    }

    /// Headers in the order they came; names may repeat.
    #[derive(Clone, Debug, Default)]
    pub struct HeaderMap(pub Vec<(HeaderName, HeaderValue)>);

    impl HeaderMap {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn get(&self, name: impl AsHeaderName) -> Option<&HeaderValue> {
            let name = name.header_name();
            self.0.iter().find(|(k, _)| k.0 == name).map(|(_, v)| v)
        }

        pub fn get_all(&self, name: impl AsHeaderName) -> GetAll<'_> {
            let name = name.header_name();
            GetAll(self.0.iter().filter(|(k, _)| k.0 == name).map(|(_, v)| v).collect())
        }

        pub fn contains_key(&self, name: impl AsHeaderName) -> bool {
            self.get(name).is_some()
        }

        /// Replaces every value of `name` with `value`.
        pub fn insert(&mut self, name: HeaderName, value: HeaderValue) -> Option<HeaderValue> {
            let old = self.0.iter().position(|(k, _)| *k == name).map(|index| self.0.remove(index).1);
            self.0.retain(|(k, _)| *k != name);
            self.0.push((name, value));
            old
        }

        pub fn append(&mut self, name: HeaderName, value: HeaderValue) -> bool {
            self.0.push((name, value));
            true
        }

        pub fn remove(&mut self, name: impl AsHeaderName) -> Option<HeaderValue> {
            let name = name.header_name().into_owned();
            let first = self.0.iter().position(|(k, _)| k.0 == name).map(|index| self.0[index].1.clone());
            self.0.retain(|(k, _)| k.0 != name);
            first
        }

        pub fn iter(&self) -> impl Iterator<Item = (&HeaderName, &HeaderValue)> {
            self.0.iter().map(|(k, v)| (k, v))
        }
        pub fn keys(&self) -> impl Iterator<Item = &HeaderName> {
            self.0.iter().map(|(k, _)| k)
        }
        pub fn len(&self) -> usize {
            self.0.len()
        }
        pub fn is_empty(&self) -> bool {
            self.0.is_empty()
        }
    }

    /// Every value of one header, as reqwest's `get_all` gives them.
    pub struct GetAll<'a>(Vec<&'a HeaderValue>);

    impl<'a> GetAll<'a> {
        pub fn iter(&self) -> impl Iterator<Item = &'a HeaderValue> + '_ {
            self.0.iter().copied()
        }
    }

    impl<'a> IntoIterator for GetAll<'a> {
        type Item = &'a HeaderValue;
        type IntoIter = std::vec::IntoIter<&'a HeaderValue>;
        fn into_iter(self) -> Self::IntoIter {
            self.0.into_iter()
        }
    }

    impl<'a> IntoIterator for &'a HeaderMap {
        type Item = (&'a HeaderName, &'a HeaderValue);
        type IntoIter = std::iter::Map<
            std::slice::Iter<'a, (HeaderName, HeaderValue)>,
            fn(&'a (HeaderName, HeaderValue)) -> (&'a HeaderName, &'a HeaderValue),
        >;
        fn into_iter(self) -> Self::IntoIter {
            self.0.iter().map(|(k, v)| (k, v))
        }
    }

    macro_rules! names {
        ($($constant:ident = $text:literal),* $(,)?) => { $(pub const $constant: HeaderName = HeaderName::from_static($text);)* };
    }

    names! {
        ACCEPT = "accept",
        ACCEPT_ENCODING = "accept-encoding",
        ACCEPT_LANGUAGE = "accept-language",
        ACCEPT_RANGES = "accept-ranges",
        AUTHORIZATION = "authorization",
        CACHE_CONTROL = "cache-control",
        CONNECTION = "connection",
        CONTENT_DISPOSITION = "content-disposition",
        CONTENT_ENCODING = "content-encoding",
        CONTENT_LENGTH = "content-length",
        CONTENT_RANGE = "content-range",
        CONTENT_TYPE = "content-type",
        COOKIE = "cookie",
        ETAG = "etag",
        HOST = "host",
        IF_MODIFIED_SINCE = "if-modified-since",
        IF_NONE_MATCH = "if-none-match",
        IF_RANGE = "if-range",
        LAST_MODIFIED = "last-modified",
        LOCATION = "location",
        ORIGIN = "origin",
        RANGE = "range",
        REFERER = "referer",
        RETRY_AFTER = "retry-after",
        SET_COOKIE = "set-cookie",
        USER_AGENT = "user-agent",
        WWW_AUTHENTICATE = "www-authenticate",
    }
}

use header::{HeaderMap, HeaderName, HeaderValue};

/// Turns names and values of either kind into header text, as reqwest's `header` accepts.
pub trait IntoHeaderName {
    fn into_header_name(self) -> Result<String>;
}

impl IntoHeaderName for HeaderName {
    fn into_header_name(self) -> Result<String> {
        Ok(self.0.into_owned())
    }
}
impl IntoHeaderName for &HeaderName {
    fn into_header_name(self) -> Result<String> {
        Ok(self.0.to_string())
    }
}
impl IntoHeaderName for &str {
    fn into_header_name(self) -> Result<String> {
        Ok(HeaderName::from_bytes(self.as_bytes())?.0.into_owned())
    }
}
impl IntoHeaderName for String {
    fn into_header_name(self) -> Result<String> {
        self.as_str().into_header_name()
    }
}
impl IntoHeaderName for &String {
    fn into_header_name(self) -> Result<String> {
        self.as_str().into_header_name()
    }
}

pub trait IntoHeaderValue {
    fn into_header_value(self) -> Result<String>;
}

impl IntoHeaderValue for HeaderValue {
    fn into_header_value(self) -> Result<String> {
        Ok(self.0)
    }
}
impl IntoHeaderValue for &HeaderValue {
    fn into_header_value(self) -> Result<String> {
        Ok(self.0.clone())
    }
}
impl IntoHeaderValue for &str {
    fn into_header_value(self) -> Result<String> {
        Ok(HeaderValue::from_str(self)?.0)
    }
}
impl IntoHeaderValue for String {
    fn into_header_value(self) -> Result<String> {
        Ok(HeaderValue::from_str(&self)?.0)
    }
}
impl IntoHeaderValue for &String {
    fn into_header_value(self) -> Result<String> {
        Ok(HeaderValue::from_str(self)?.0)
    }
}

/// Anything reqwest takes as a URL.
pub trait IntoUrl {
    fn into_url(self) -> Result<Url>;
}

impl IntoUrl for Url {
    fn into_url(self) -> Result<Url> {
        Ok(self)
    }
}
impl IntoUrl for &Url {
    fn into_url(self) -> Result<Url> {
        Ok(self.clone())
    }
}
impl IntoUrl for &str {
    fn into_url(self) -> Result<Url> {
        Url::parse(self).map_err(|e| anyhow::anyhow!("{self} is not a valid URL: {e}").into())
    }
}
impl IntoUrl for String {
    fn into_url(self) -> Result<Url> {
        self.as_str().into_url()
    }
}
impl IntoUrl for &String {
    fn into_url(self) -> Result<Url> {
        self.as_str().into_url()
    }
}

pub mod multipart {
    use super::Result;
    use std::borrow::Cow;

    pub struct Part {
        pub data: Vec<u8>,
        pub file_name: Option<String>,
        pub mime: Option<String>,
    }

    impl Part {
        pub fn bytes(data: impl Into<Cow<'static, [u8]>>) -> Self {
            Self { data: data.into().into_owned(), file_name: None, mime: None }
        }

        pub fn text(text: impl Into<Cow<'static, str>>) -> Self {
            Self { data: text.into().into_owned().into_bytes(), file_name: None, mime: None }
        }

        pub fn file_name(mut self, name: impl Into<Cow<'static, str>>) -> Self {
            self.file_name = Some(name.into().into_owned());
            self
        }

        pub fn mime_str(mut self, mime: &str) -> Result<Self> {
            if mime.contains(['\r', '\n']) || !mime.contains('/') {
                return Err(anyhow::anyhow!("{mime} is not a media type").into());
            }
            self.mime = Some(mime.to_string());
            Ok(self)
        }
    }

    #[derive(Default)]
    pub struct Form {
        parts: Vec<(String, Part)>,
        boundary: String,
    }

    impl Form {
        pub fn new() -> Self {
            let mut random = [0u8; 12];
            extras::random::fill(&mut random)
                .expect("the operating system gave no random bytes; an all-zero identifier would be guessable");
            let boundary = format!("cascade-{}", random.iter().map(|b| format!("{b:02x}")).collect::<String>());
            Self { parts: Vec::new(), boundary }
        }

        pub fn text(self, name: impl Into<Cow<'static, str>>, value: impl Into<Cow<'static, str>>) -> Self {
            self.part(name, Part::text(value))
        }

        pub fn part(mut self, name: impl Into<Cow<'static, str>>, part: Part) -> Self {
            self.parts.push((name.into().into_owned(), part));
            self
        }

        pub fn boundary(&self) -> &str {
            &self.boundary
        }

        /// The body and its content type.
        pub fn encode(self) -> (Vec<u8>, String) {
            let quote = |text: &str| text.replace('\\', "\\\\").replace('"', "\\\"").replace(['\r', '\n'], " ");
            let mut body = Vec::new();
            for (name, part) in self.parts {
                body.extend_from_slice(
                    format!("--{}\r\ncontent-disposition: form-data; name=\"{}\"", self.boundary, quote(&name))
                        .as_bytes(),
                );
                if let Some(file) = &part.file_name {
                    body.extend_from_slice(format!("; filename=\"{}\"", quote(file)).as_bytes());
                }
                body.extend_from_slice(b"\r\n");
                if let Some(mime) = &part.mime {
                    body.extend_from_slice(format!("content-type: {mime}\r\n").as_bytes());
                }
                body.extend_from_slice(b"\r\n");
                body.extend_from_slice(&part.data);
                body.extend_from_slice(b"\r\n");
            }
            body.extend_from_slice(format!("--{}--\r\n", self.boundary).as_bytes());
            (body, format!("multipart/form-data; boundary={}", self.boundary))
        }
    }
}

/// A client: Cascade's HTTP client with the defaults reqwest's callers relied on. Cloning shares the connection pool.
#[derive(Clone)]
pub struct Client {
    inner: client::Client,
    default_timeout: Option<Duration>,
}

impl Client {
    /// A client for `destination` that leaves the domain policy to its callers, as the reqwest clients did: it only
    /// enforces HTTPS for public hosts and the address checks.
    pub fn for_destination(destination: Destination, options: Options, timeout: Option<Duration>) -> Self {
        let policy = Policy { mode: crate::Mode::Allow, ..Policy::default() };
        Self { inner: client::Client::new(policy, destination, options), default_timeout: timeout }
    }

    pub fn request(&self, method: Method, url: impl IntoUrl) -> RequestBuilder {
        let request = url.into_url().map(|url| client::Request {
            method: method.as_str().to_string(),
            url,
            headers: Vec::new(),
            body: Vec::new(),
            timeout: self.default_timeout,
        });
        RequestBuilder { client: self.clone(), request }
    }

    pub fn get(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::GET, url)
    }
    pub fn post(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::POST, url)
    }
    pub fn put(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::PUT, url)
    }
    pub fn patch(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::PATCH, url)
    }
    pub fn delete(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::DELETE, url)
    }
    pub fn head(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::HEAD, url)
    }

    /// The HTTP/1.1 client underneath, for code that wants its limits and piecewise bodies directly.
    pub fn native(&self) -> &client::Client {
        &self.inner
    }
}

#[must_use = "a request does nothing until it is sent"]
pub struct RequestBuilder {
    client: Client,
    request: Result<client::Request>,
}

impl RequestBuilder {
    fn edit(mut self, change: impl FnOnce(&mut client::Request) -> Result<()>) -> Self {
        if let Ok(request) = &mut self.request
            && let Err(error) = change(request)
        {
            self.request = Err(error);
        }
        self
    }

    fn set(request: &mut client::Request, name: String, value: String) {
        request.headers.retain(|(k, _)| *k != name);
        request.headers.push((name, value));
    }

    pub fn header(self, name: impl IntoHeaderName, value: impl IntoHeaderValue) -> Self {
        let pair = name.into_header_name().and_then(|name| Ok((name, value.into_header_value()?)));
        self.edit(|request| {
            let (name, value) = pair?;
            request.headers.push((name, value));
            Ok(())
        })
    }

    pub fn headers(self, headers: HeaderMap) -> Self {
        self.edit(|request| {
            for (name, value) in headers.0 {
                Self::set(request, name.0.into_owned(), value.0);
            }
            Ok(())
        })
    }

    pub fn bearer_auth(self, token: impl fmt::Display) -> Self {
        let value = format!("Bearer {token}");
        self.edit(|request| {
            Self::set(request, "authorization".into(), HeaderValue::from_str(&value)?.0);
            Ok(())
        })
    }

    pub fn basic_auth(self, user: impl fmt::Display, password: Option<impl fmt::Display>) -> Self {
        let pair = match password {
            Some(password) => format!("{user}:{password}"),
            None => format!("{user}:"),
        };
        let value = format!("Basic {}", extras::encoding::base64(pair.as_bytes()));
        self.edit(|request| {
            Self::set(request, "authorization".into(), value);
            Ok(())
        })
    }

    /// Adds query parameters from anything that serializes to pairs (a slice of tuples, a map or a struct).
    pub fn query<T: Serialize + ?Sized>(self, query: &T) -> Self {
        let pairs = pairs(query);
        self.edit(|request| {
            let pairs = pairs?;
            if !pairs.is_empty() {
                let mut url = request.url.query_pairs_mut();
                for (key, value) in &pairs {
                    url.append_pair(key, value);
                }
            }
            Ok(())
        })
    }

    pub fn form<T: Serialize + ?Sized>(self, form: &T) -> Self {
        let pairs = pairs(form);
        self.edit(|request| {
            let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs?).finish();
            Self::set(request, "content-type".into(), "application/x-www-form-urlencoded".into());
            request.body = body.into_bytes();
            Ok(())
        })
    }

    pub fn json<T: Serialize + ?Sized>(self, value: &T) -> Self {
        let body = serde_json::to_vec(value).map_err(|e| Error::from(anyhow::Error::new(e)));
        self.edit(|request| {
            request.body = body?;
            if !request.headers.iter().any(|(k, _)| k == "content-type") {
                request.headers.push(("content-type".into(), "application/json".into()));
            }
            Ok(())
        })
    }

    pub fn body(self, body: impl Into<Body>) -> Self {
        let body = body.into();
        self.edit(|request| {
            request.body = body.0;
            Ok(())
        })
    }

    pub fn multipart(self, form: multipart::Form) -> Self {
        let (body, content_type) = form.encode();
        self.edit(|request| {
            Self::set(request, "content-type".into(), content_type);
            request.body = body;
            Ok(())
        })
    }

    pub fn timeout(self, timeout: Duration) -> Self {
        self.edit(|request| {
            request.timeout = Some(timeout);
            Ok(())
        })
    }

    pub async fn send(self) -> Result<Response> {
        let request = self.request?;
        let url = request.url.clone();
        let response = self.client.inner.execute(request).await?;
        Ok(Response::new(response, url))
    }
}

/// A request body.
pub struct Body(Vec<u8>);

impl From<Vec<u8>> for Body {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}
impl From<&'static [u8]> for Body {
    fn from(bytes: &'static [u8]) -> Self {
        Self(bytes.to_vec())
    }
}
impl From<String> for Body {
    fn from(text: String) -> Self {
        Self(text.into_bytes())
    }
}
impl From<&'static str> for Body {
    fn from(text: &'static str) -> Self {
        Self(text.as_bytes().to_vec())
    }
}

/// Serializes a query or form into pairs through JSON, which covers slices of pairs, maps and flat structs.
fn pairs<T: Serialize + ?Sized>(value: &T) -> Result<Vec<(String, String)>> {
    let text = |value: &serde_json::Value| match value {
        serde_json::Value::String(text) => Some(text.clone()),
        serde_json::Value::Null => None,
        other => Some(other.to_string()),
    };
    let value = serde_json::to_value(value).map_err(|e| Error::from(anyhow::Error::new(e)))?;
    let mut out = Vec::new();
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                match item {
                    serde_json::Value::Array(pair) if pair.len() == 2 => {
                        if let (Some(key), Some(value)) = (text(&pair[0]), text(&pair[1])) {
                            out.push((key, value));
                        }
                    }
                    _ => return Err(anyhow::anyhow!("query and form lists must hold pairs").into()),
                }
            }
        }
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                if let Some(value) = text(&value) {
                    out.push((key, value));
                }
            }
        }
        serde_json::Value::Null => {}
        _ => return Err(anyhow::anyhow!("query and form values must be pairs, a map or a struct").into()),
    }
    Ok(out)
}

/// A response whose body has not been read yet.
pub struct Response {
    status: StatusCode,
    headers: HeaderMap,
    url: Url,
    body: client::Body,
}

impl Response {
    fn new(response: client::Response, url: Url) -> Self {
        let headers = HeaderMap(
            response
                .headers
                .0
                .into_iter()
                .map(|(name, value)| (HeaderName(Cow::Owned(name)), HeaderValue(value, false)))
                .collect(),
        );
        Self { status: StatusCode(response.status), headers, url, body: response.body }
    }

    pub fn status(&self) -> StatusCode {
        self.status
    }
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// The length the server announced; unknown for chunked or compressed bodies, which are decoded on the way.
    pub fn content_length(&self) -> Option<u64> {
        if self.headers.get("content-encoding").is_some_and(|v| !v.0.eq_ignore_ascii_case("identity")) {
            return None;
        }
        self.headers.get("content-length").and_then(|v| v.0.trim().parse().ok())
    }

    pub async fn bytes(mut self) -> Result<Vec<u8>> {
        Ok(self.body.bytes(usize::MAX).await?)
    }

    pub async fn text(self) -> Result<String> {
        let bytes = self.bytes().await?;
        Ok(String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
    }

    pub async fn json<T: DeserializeOwned>(self) -> Result<T> {
        let bytes = self.bytes().await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| anyhow::Error::new(e).context("the response is not the expected JSON").into())
    }

    /// The next piece of the body; `None` at the end.
    pub async fn chunk(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(self.body.chunk().await?)
    }

    /// The body as a stream of pieces, for answers read as they arrive (server-sent events).
    pub fn bytes_stream(self) -> impl futures_util::Stream<Item = Result<Vec<u8>>> + Send + Unpin {
        Box::pin(futures_util::stream::unfold(Some(self.body), |body| async move {
            let mut body = body?;
            match body.chunk().await {
                Ok(Some(piece)) => Some((Ok(piece), Some(body))),
                Ok(None) => None,
                Err(error) => Some((Err(Error::from(error)), None)),
            }
        }))
    }

    pub fn error_for_status(self) -> Result<Self> {
        if self.status.is_client_error() || self.status.is_server_error() {
            return Err(anyhow::anyhow!("HTTP status {} for {}", self.status, self.url).into());
        }
        Ok(self)
    }
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response").field("status", &self.status).field("url", &self.url.as_str()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_reads_like_reqwest() {
        assert_eq!(StatusCode::NOT_FOUND.to_string(), "404 Not Found");
        assert!(StatusCode::OK.is_success());
        assert_eq!(StatusCode::UNAUTHORIZED, 401);
    }

    #[test]
    fn pairs_come_from_tuples_maps_and_structs() {
        assert_eq!(
            pairs(&[("q", "rust lang"), ("n", "5")]).unwrap(),
            vec![("q".into(), "rust lang".into()), ("n".into(), "5".into())]
        );
        #[derive(Serialize)]
        struct Search {
            q: &'static str,
            limit: u32,
            page: Option<u32>,
        }
        // Struct fields come out in name order (through a JSON map); servers do not depend on parameter order.
        let mut found = pairs(&Search { q: "x", limit: 3, page: None }).unwrap();
        found.sort();
        assert_eq!(found, vec![("limit".into(), "3".into()), ("q".into(), "x".into())]);
    }

    #[test]
    fn multipart_frames_every_part() {
        let form = multipart::Form::new()
            .text("model", "whisper")
            .part("file", multipart::Part::bytes(vec![1, 2, 3]).file_name("a.wav").mime_str("audio/wav").unwrap());
        let boundary = form.boundary().to_string();
        let (body, content_type) = form.encode();
        assert_eq!(content_type, format!("multipart/form-data; boundary={boundary}"));
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("name=\"model\"\r\n\r\nwhisper\r\n"));
        assert!(text.contains("name=\"file\"; filename=\"a.wav\"\r\ncontent-type: audio/wav\r\n\r\n"));
        assert!(text.ends_with(&format!("--{boundary}--\r\n")));
    }

    #[test]
    fn header_maps_find_names_in_any_case() {
        let mut headers = HeaderMap::new();
        headers.append(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert_eq!(headers.get("Content-Type").unwrap().to_str().unwrap(), "text/plain");
        assert_eq!(headers.get(header::CONTENT_TYPE).unwrap().to_str().unwrap(), "text/plain");
    }

    /// A real exchange against a local server: query, form body, headers, status, streamed body.
    #[tokio::test]
    async fn sends_and_reads_through_cascades_client() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0u8; 4096];
            loop {
                let read = socket.read(&mut buffer).await.unwrap();
                request.extend_from_slice(&buffer[..read]);
                let text = String::from_utf8_lossy(&request);
                if let Some(end) = text.find("\r\n\r\n") {
                    let length: usize = text
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    if request.len() >= end + 4 + length {
                        break;
                    }
                }
            }
            let body = "data: one\n\ndata: two\n\n";
            let answer = format!(
                "HTTP/1.1 201 Created\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(answer.as_bytes()).await.unwrap();
            String::from_utf8(request).unwrap()
        });
        let client = Client::for_destination(Destination::Loopback, Options::default(), None);
        let response = client
            .post(format!("http://127.0.0.1:{port}/v1/x"))
            .query(&[("a", "b c")])
            .bearer_auth("secret")
            .header(header::ACCEPT, "text/event-stream")
            .form(&[("k", "v&w")])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(response.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap(), "text/event-stream");
        use futures_util::StreamExt;
        let mut stream = response.bytes_stream();
        let mut body = Vec::new();
        while let Some(piece) = stream.next().await {
            body.extend(piece.unwrap());
        }
        assert_eq!(String::from_utf8(body).unwrap(), "data: one\n\ndata: two\n\n");
        let request = server.await.unwrap();
        assert!(request.starts_with("POST /v1/x?a=b+c HTTP/1.1\r\n"), "{request}");
        assert!(request.contains("authorization: Bearer secret\r\n"));
        assert!(request.contains("content-type: application/x-www-form-urlencoded\r\n"));
        assert!(request.ends_with("k=v%26w"));
    }

    /// Real HTTPS through the policy resolver, TLS and gzip: `cargo test -p netwrd -- --ignored live`.
    #[tokio::test]
    #[ignore]
    async fn live_https_page_and_json() {
        let client = crate::client(Destination::Public);
        let page = client.get("https://example.com/").send().await.unwrap();
        assert!(page.status().is_success());
        assert!(page.text().await.unwrap().contains("Example Domain"));
        let api = client
            .get("https://huggingface.co/api/models")
            .query(&[("search", "Llama-3.2-1B"), ("limit", "2")])
            .send()
            .await
            .unwrap();
        assert!(api.status().is_success(), "{}", api.status());
        let models: Vec<serde_json::Value> = api.json().await.unwrap();
        assert!(!models.is_empty());
    }
}
