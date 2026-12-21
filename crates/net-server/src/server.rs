//! An HTTP/1.1 server for Cascade's local services: keep-alive with pipelined requests, optional TLS, a cap on open
//! connections, time limits on every read, bounded heads and bodies, and WebSocket upgrades. Requests are parsed by
//! [`crate::http`], so every response carries its security headers; a handler answers with a [`Reply`].

use crate::http::{self, Request, Response};
use crate::stream::{Buffered, Stream};
use crate::ws::{Role, WebSocket};
use anyhow::{Context, Result, ensure};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

#[derive(Clone)]
pub struct Limits {
    pub max_head: usize,
    pub max_body: usize,
    /// How long to wait for a request to arrive, and for each read inside one.
    pub read_timeout: Duration,
    /// How long an idle keep-alive connection is held.
    pub keep_alive: Duration,
    pub max_requests_per_connection: usize,
    pub max_connections: usize,
    pub methods: &'static [&'static str],
    /// Refuse connections from anywhere but this machine.
    pub loopback_only: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_head: 16 * 1024,
            max_body: 8 << 20,
            read_timeout: Duration::from_secs(15),
            keep_alive: Duration::from_secs(30),
            max_requests_per_connection: 200,
            max_connections: 256,
            methods: http::DEFAULT_METHODS,
            loopback_only: true,
        }
    }
}

pub type Upgrade = Box<dyn FnOnce(WebSocket<Stream>) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// What a handler answers: a response, or a WebSocket and what to do with it.
pub enum Reply {
    Http(Response),
    WebSocket { protocol: Option<String>, run: Upgrade },
}

impl From<Response> for Reply {
    fn from(response: Response) -> Self {
        Self::Http(response)
    }
}

impl Reply {
    pub fn websocket<F, Fut>(run: F) -> Self
    where
        F: FnOnce(WebSocket<Stream>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self::WebSocket { protocol: None, run: Box::new(move |ws| Box::pin(run(ws))) }
    }
}

/// Serves until `shutdown` finishes. `tls` turns on HTTPS.
pub async fn serve<H, F>(
    listener: TcpListener,
    tls: Option<Arc<crate::tls::ServerSettings>>,
    limits: Limits,
    handler: H,
    shutdown: impl Future<Output = ()>,
) -> Result<()>
where
    H: Fn(Request, SocketAddr) -> F + Send + Sync + 'static,
    F: Future<Output = Reply> + Send + 'static,
{
    let handler = Arc::new(handler);
    let slots = Arc::new(tokio::sync::Semaphore::new(limits.max_connections.max(1)));
    let limits = Arc::new(limits);
    tokio::pin!(shutdown);
    loop {
        let (tcp, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(pair) => pair,
                // Running out of file handles and similar passing errors must not stop the server.
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            _ = &mut shutdown => return Ok(()),
        };
        if limits.loopback_only && !peer.ip().is_loopback() {
            continue;
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            let mut tcp = tcp;
            tokio::spawn(async move {
                let _ = tcp.write_all(&Response::text(503, "busy").encode(false)).await;
            });
            continue;
        };
        let _ = tcp.set_nodelay(true);
        let (handler, limits, tls) = (handler.clone(), limits.clone(), tls.clone());
        tokio::spawn(async move {
            let stream = match tls {
                Some(config) => {
                    match tokio::time::timeout(limits.read_timeout, crate::tls::accept(tcp, config)).await {
                        Ok(Ok(stream)) => stream,
                        _ => return,
                    }
                }
                None => Stream::Plain(tcp),
            };
            let _ = connection(stream, peer, &limits, handler.as_ref()).await;
            drop(permit);
        });
    }
}

/// Reads one request from a buffered connection: `None` when the client closed it between requests.
pub async fn read_request<S: tokio::io::AsyncRead + Unpin>(
    io: &mut Buffered<S>,
    limits: &Limits,
) -> Result<Option<Request>> {
    if io.buffered().is_empty() && io.fill().await? == 0 {
        return Ok(None);
    }
    let raw = io.read_until(b"\r\n\r\n", limits.max_head).await?;
    let head = std::str::from_utf8(&raw[..raw.len() - 4]).context("the request head is not text")?;
    let mut request = http::parse_head_with(head, limits.methods)?;
    let length: usize = match request.headers.get("content-length") {
        Some(v) => v.trim().parse().context("invalid content length")?,
        None => 0,
    };
    ensure!(length <= limits.max_body, "request body too large");
    if length > 0 {
        request.body = tokio::time::timeout(limits.read_timeout, io.read_exact(length))
            .await
            .context("the request body did not arrive in time")??;
    }
    Ok(Some(request))
}

/// Closes after an error answer without losing it: the client may still be sending, and closing a socket with unread
/// data makes the system reset it, which can throw away the answer before the client reads it.
async fn linger(io: &mut Buffered<Stream>) {
    let _ = io.inner.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        let mut drained = 0usize;
        while drained < (1 << 20) {
            match io.read_some(64 * 1024).await {
                Ok(piece) if !piece.is_empty() => drained += piece.len(),
                _ => break,
            }
        }
    })
    .await;
}

async fn connection<H, F>(stream: Stream, peer: SocketAddr, limits: &Limits, handler: &H) -> Result<()>
where
    H: Fn(Request, SocketAddr) -> F,
    F: Future<Output = Reply>,
{
    let mut io = Buffered::new(stream);
    for served in 0..limits.max_requests_per_connection {
        let wait = if served == 0 { limits.read_timeout } else { limits.keep_alive };
        let request = match tokio::time::timeout(wait, read_request(&mut io, limits)).await {
            Err(_) => {
                if served == 0 {
                    let _ = io.inner.write_all(&Response::text(408, "request timeout").encode(false)).await;
                }
                return Ok(());
            }
            Ok(Ok(None)) => return Ok(()),
            Ok(Ok(Some(request))) => request,
            Ok(Err(error)) => {
                let status = if error.to_string().contains("too large") {
                    413
                } else if error.to_string().contains("method not allowed") {
                    405
                } else {
                    400
                };
                let _ = io.inner.write_all(&Response::text(status, "bad request").encode(false)).await;
                linger(&mut io).await;
                return Ok(());
            }
        };
        let head_only = request.method == "HEAD";
        let wants_close = request
            .headers
            .get("connection")
            .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")));
        let upgrade = crate::ws::is_upgrade(&request).then(|| request.headers.clone());
        match handler(request, peer).await {
            Reply::Http(response) => {
                let keep = !wants_close && served + 1 < limits.max_requests_per_connection;
                io.inner.write_all(&response.encode_with(head_only, keep)).await?;
                io.inner.flush().await?;
                if !keep {
                    let _ = io.inner.shutdown().await;
                    return Ok(());
                }
            }
            Reply::WebSocket { protocol, run } => {
                let Some(headers) = upgrade else {
                    io.inner.write_all(&Response::text(400, "not a WebSocket request").encode(false)).await?;
                    return Ok(());
                };
                let request = Request {
                    method: "GET".into(),
                    path: String::new(),
                    query: Default::default(),
                    cookies: Default::default(),
                    headers,
                    body: Vec::new(),
                };
                match crate::ws::handshake(&request, protocol.as_deref()) {
                    Ok(answer) => {
                        io.inner.write_all(&answer).await?;
                        io.inner.flush().await?;
                        run(WebSocket::from_buffered(io, Role::Server)).await;
                    }
                    Err(_) => {
                        io.inner.write_all(&Response::text(400, "bad WebSocket request").encode(false)).await?;
                    }
                }
                return Ok(());
            }
        }
    }
    Ok(())
}
