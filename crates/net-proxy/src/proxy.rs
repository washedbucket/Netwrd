//! Going out through a proxy: SOCKS5 (RFC 1928, with user name and password from RFC 1929) and HTTP CONNECT. With
//! `socks5h` the proxy looks the name up, so a Tor or VPN proxy also sees no DNS from this machine. The proxy itself
//! must be on this machine or the local network, and the destination still goes through the policy first.

use crate::stream::Buffered;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", tag = "kind")]
pub enum Proxy {
    /// SOCKS5; with `remote_dns` the proxy resolves names (`socks5h://`).
    Socks5 {
        address: SocketAddr,
        #[serde(default)]
        remote_dns: bool,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
    /// An HTTP proxy that tunnels with CONNECT.
    Http { address: SocketAddr },
}

impl Proxy {
    /// `socks5://127.0.0.1:1080`, `socks5h://user:pass@127.0.0.1:9050` or `http://127.0.0.1:8080`.
    pub fn parse(raw: &str) -> Result<Self> {
        let url = url::Url::parse(raw.trim()).with_context(|| format!("{raw} is not a proxy address"))?;
        let host =
            url.host_str().context("the proxy address has no host")?.trim_start_matches('[').trim_end_matches(']');
        let ip: IpAddr = host.parse().context("give the proxy as an IP address, such as 127.0.0.1")?;
        let user = (!url.username().is_empty()).then(|| url.username().to_string());
        let proxy = match url.scheme() {
            "socks5" | "socks5h" => Self::Socks5 {
                address: SocketAddr::new(ip, url.port().unwrap_or(1080)),
                remote_dns: url.scheme() == "socks5h",
                username: user,
                password: url.password().map(str::to_string),
            },
            "http" => {
                ensure!(user.is_none(), "HTTP proxies with a password are not supported");
                Self::Http { address: SocketAddr::new(ip, url.port().unwrap_or(8080)) }
            }
            other => bail!("unsupported proxy type {other}; use socks5, socks5h or http"),
        };
        proxy.check()?;
        Ok(proxy)
    }

    pub fn address(&self) -> SocketAddr {
        match self {
            Self::Socks5 { address, .. } | Self::Http { address } => *address,
        }
    }

    /// True when the proxy resolves names itself, so the stack should not.
    pub fn resolves_names(&self) -> bool {
        match self {
            Self::Socks5 { remote_dns, .. } => *remote_dns,
            Self::Http { .. } => true,
        }
    }

    /// Proxies must be local: a public one would carry requests the firewall cannot see where they go.
    pub fn check(&self) -> Result<()> {
        let ip = self.address().ip();
        ensure!(crate::is_lan(ip), "the proxy {ip} must be on this machine or the local network");
        Ok(())
    }

    /// Connects to the proxy and asks it for a tunnel to `host:port`.
    pub async fn tunnel(&self, host: &str, port: u16, timeout: std::time::Duration) -> Result<TcpStream> {
        self.check()?;
        let mut tcp = tokio::time::timeout(timeout, TcpStream::connect(self.address()))
            .await
            .context("the proxy did not answer in time")?
            .with_context(|| format!("could not reach the proxy at {}", self.address()))?;
        tcp.set_nodelay(true)?;
        let work = async {
            match self {
                Self::Socks5 { username, password, .. } => {
                    socks5(&mut tcp, host, port, username.as_deref().zip(password.as_deref())).await
                }
                Self::Http { .. } => connect(&mut tcp, host, port).await,
            }
        };
        tokio::time::timeout(timeout, work).await.context("the proxy did not open the tunnel in time")??;
        Ok(tcp)
    }
}

/// The SOCKS5 handshake on a connected socket.
pub async fn socks5(tcp: &mut TcpStream, host: &str, port: u16, login: Option<(&str, &str)>) -> Result<()> {
    let methods: &[u8] = if login.is_some() { &[0x00, 0x02] } else { &[0x00] };
    let mut hello = vec![5, methods.len() as u8];
    hello.extend_from_slice(methods);
    tcp.write_all(&hello).await?;
    let mut reader = Buffered::new(&mut *tcp);
    let chosen = reader.read_exact(2).await?;
    ensure!(chosen[0] == 5, "the proxy does not speak SOCKS5");
    match chosen[1] {
        0x00 => {}
        0x02 => {
            let (user, pass) = login.context("the proxy asks for a user name and password")?;
            ensure!(user.len() <= 255 && pass.len() <= 255, "the proxy user name or password is too long");
            let mut auth = vec![1, user.len() as u8];
            auth.extend_from_slice(user.as_bytes());
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass.as_bytes());
            reader.inner.write_all(&auth).await?;
            let answer = reader.read_exact(2).await?;
            ensure!(answer[1] == 0, "the proxy refused the user name and password");
        }
        0xff => bail!("the proxy accepts none of the offered sign-in methods"),
        other => bail!("the proxy chose an unknown sign-in method {other}"),
    }
    let mut request = vec![5, 1, 0];
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            ensure!(bare.len() <= 255, "the host name is too long for SOCKS5");
            request.push(3);
            request.push(bare.len() as u8);
            request.extend_from_slice(bare.as_bytes());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    reader.inner.write_all(&request).await?;
    let head = reader.read_exact(4).await?;
    ensure!(head[0] == 5, "the proxy answered with something other than SOCKS5");
    if head[1] != 0 {
        bail!(
            "the proxy could not connect: {}",
            match head[1] {
                1 => "general failure",
                2 => "not allowed by its rules",
                3 => "network unreachable",
                4 => "host unreachable",
                5 => "connection refused",
                6 => "TTL expired",
                7 => "command not supported",
                8 => "address type not supported",
                _ => "unknown error",
            }
        );
    }
    let rest = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => reader.read_exact(1).await?[0] as usize + 2,
        _ => bail!("the proxy answered with an unknown address type"),
    };
    reader.read_exact(rest).await?;
    ensure!(reader.buffered().is_empty(), "the proxy sent data before the tunnel opened");
    Ok(())
}

/// The HTTP CONNECT handshake on a connected socket.
pub async fn connect(tcp: &mut TcpStream, host: &str, port: u16) -> Result<()> {
    ensure!(!host.contains(['\r', '\n', ' ']), "the host name is not valid");
    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    tcp.write_all(format!("CONNECT {authority} HTTP/1.1\r\nhost: {authority}\r\n\r\n").as_bytes()).await?;
    let mut reader = Buffered::new(&mut *tcp);
    let head = reader.read_until(b"\r\n\r\n", 16 * 1024).await?;
    let line = String::from_utf8_lossy(&head);
    let status: u16 =
        line.split(' ').nth(1).and_then(|s| s.parse().ok()).context("the proxy sent a malformed answer")?;
    ensure!((200..300).contains(&status), "the proxy refused the tunnel with status {status}");
    ensure!(reader.buffered().is_empty(), "the proxy sent data before the tunnel opened");
    Ok(())
}
