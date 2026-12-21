//! One connection type for the whole stack: a plain TCP stream, or TLS on top of one as a client or as a server. The
//! client, the server, WebSocket and the proxies all read and write through it, so none of them cares which it is.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

pub enum Stream {
    Plain(TcpStream),
    /// TLS, client or server side, by the implementation written in this crate.
    Own(Box<crate::tls13::Stream<TcpStream>>),
}

impl Stream {
    pub fn tcp(&self) -> &TcpStream {
        match self {
            Self::Plain(s) => s,
            Self::Own(s) => s.get_ref(),
        }
    }

    pub fn is_tls(&self) -> bool {
        !matches!(self, Self::Plain(_))
    }

    pub fn peer(&self) -> io::Result<SocketAddr> {
        self.tcp().peer_addr()
    }

    /// The protocol TLS agreed on through ALPN, such as `http/1.1`.
    pub fn alpn(&self) -> Option<&[u8]> {
        match self {
            Self::Plain(_) => None,
            Self::Own(s) => s.alpn(),
        }
    }

    /// True when the other side has closed an idle connection (or sent something no request asked for), checked
    /// without waiting. A pooled connection that fails this is thrown away instead of being reused.
    pub fn is_stale(&mut self) -> bool {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut byte = [0u8; 1];
        let mut buf = ReadBuf::new(&mut byte);
        !matches!(Pin::new(self).poll_read(&mut cx, &mut buf), Poll::Pending)
    }
}

impl AsyncRead for Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Own(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, data),
            Self::Own(s) => Pin::new(s.as_mut()).poll_write(cx, data),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Own(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(s) => s.is_write_vectored(),
            Self::Own(s) => s.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Own(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Own(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// A stream with a read buffer in front, so a parser can look at bytes, take what it needs and leave the rest for the
/// next message (pipelined requests, the start of a WebSocket frame after the handshake).
pub struct Buffered<S> {
    pub inner: S,
    buf: Vec<u8>,
    start: usize,
}

const READ_CHUNK: usize = 64 * 1024;

struct Truncate<'a>(&'a mut Vec<u8>, usize);

impl Drop for Truncate<'_> {
    fn drop(&mut self) {
        self.0.truncate(self.1);
    }
}

impl<S: AsyncRead + Unpin> Buffered<S> {
    pub fn new(inner: S) -> Self {
        Self { inner, buf: Vec::new(), start: 0 }
    }

    pub fn with_leftover(inner: S, leftover: Vec<u8>) -> Self {
        Self { inner, buf: leftover, start: 0 }
    }

    /// The bytes read but not yet taken.
    pub fn buffered(&self) -> &[u8] {
        &self.buf[self.start..]
    }

    pub fn consume(&mut self, count: usize) {
        self.start = (self.start + count).min(self.buf.len());
        if self.start == self.buf.len() {
            self.buf.clear();
            self.start = 0;
        }
    }

    /// Reads more from the stream into the buffer; `Ok(0)` means the other side closed it. Cancel-safe: dropped
    /// before it finishes, it leaves the buffer as it was, so it can wait in a `select!`.
    pub async fn fill(&mut self) -> io::Result<usize> {
        use tokio::io::AsyncReadExt;
        if self.start > 0 && self.start * 2 >= self.buf.len() {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        let kept = self.buf.len();
        self.buf.resize(kept + READ_CHUNK, 0);
        let mut guard = Truncate(&mut self.buf, kept);
        let read = self.inner.read(&mut guard.0[kept..]).await?;
        guard.1 = kept + read;
        Ok(read)
    }

    /// Everything up to and including `delimiter`, reading more as needed but never past `limit` bytes.
    pub async fn read_until(&mut self, delimiter: &[u8], limit: usize) -> io::Result<Vec<u8>> {
        let mut searched: usize = 0;
        loop {
            let available = self.buffered();
            let from = searched.saturating_sub(delimiter.len());
            if let Some(at) = find(&available[from..], delimiter) {
                let end = from + at + delimiter.len();
                let out = available[..end].to_vec();
                self.consume(end);
                return Ok(out);
            }
            searched = available.len();
            if searched > limit {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "the message head is too large"));
            }
            if self.fill().await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the connection closed in the middle of a message",
                ));
            }
        }
    }

    /// Exactly `count` bytes.
    pub async fn read_exact(&mut self, count: usize) -> io::Result<Vec<u8>> {
        while self.buffered().len() < count {
            if self.fill().await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the connection closed in the middle of a message",
                ));
            }
        }
        let out = self.buffered()[..count].to_vec();
        self.consume(count);
        Ok(out)
    }

    /// Up to `max` bytes: what is buffered, or one read from the stream. An empty result means the stream ended.
    pub async fn read_some(&mut self, max: usize) -> io::Result<Vec<u8>> {
        if self.buffered().is_empty() && self.fill().await? == 0 {
            return Ok(Vec::new());
        }
        let take = self.buffered().len().min(max);
        let out = self.buffered()[..take].to_vec();
        self.consume(take);
        Ok(out)
    }

    pub fn into_parts(self) -> (S, Vec<u8>) {
        let leftover = self.buf[self.start..].to_vec();
        (self.inner, leftover)
    }
}

pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
