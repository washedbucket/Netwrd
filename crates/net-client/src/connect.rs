//! Opening connections the policy allows. A name is resolved through the policy's resolver (which refuses answers
//! that point somewhere the destination may not go), every address is checked by the firewall, and the addresses are
//! tried the Happy Eyeballs way (RFC 8305): IPv6 and IPv4 alternate, and the next one starts 250 ms after the last
//! without waiting for it to fail, so a broken route costs a quarter second instead of a timeout.

use crate::proxy::Proxy;
use crate::stream::Stream;
pub use crate::tcp::{STAGGER, happy_eyeballs, happy_eyeballs_from, interleave};
use crate::{Destination, firewall, is_global, is_lan, resolve_checked};
use anyhow::{Context, Result, bail, ensure};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;

#[derive(Clone)]
pub struct Options {
    pub timeout: Duration,
    pub proxy: Option<Proxy>,
    /// Used for `https` and `wss`; the shared system-roots configuration when unset.
    pub tls: Option<crate::tls::Client>,
    /// Addresses to connect to instead of resolving the host: DNS over HTTPS reaches its server this way, since
    /// resolving the server's name would need the resolver being built.
    pub pinned: Vec<IpAddr>,
    /// The local address to connect from (a chosen interface), when set.
    pub bind: Option<IpAddr>,
}

impl Default for Options {
    fn default() -> Self {
        Self { timeout: Duration::from_secs(10), proxy: None, tls: None, pinned: Vec::new(), bind: None }
    }
}

fn permitted(destination: Destination, ip: IpAddr) -> bool {
    match destination {
        Destination::Public => is_global(ip),
        Destination::Loopback => ip.is_loopback(),
        Destination::Lan => is_lan(ip),
    }
}

/// The checked addresses for `host` (a name or an IP literal), each with `port`.
pub async fn addresses(host: &str, port: u16, destination: Destination) -> Result<Vec<SocketAddr>> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if !permitted(destination, ip) {
            bail!("{ip} is not an address this connection may reach");
        }
        firewall::check_ip(bare, ip)?;
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let found = resolve_checked(bare, destination).await?;
    Ok(found.into_iter().map(|a| SocketAddr::new(a.ip(), port)).collect())
}

/// A TCP connection to `host:port` that the policy and the firewall allow, through the proxy when one is set.
pub async fn tcp(host: &str, port: u16, destination: Destination, options: &Options) -> Result<TcpStream> {
    firewall::check_host(host.trim_start_matches('[').trim_end_matches(']'), Some(port))?;
    match &options.proxy {
        Some(proxy) if proxy.resolves_names() => proxy.tunnel(host, port, options.timeout).await,
        Some(proxy) => {
            let found = addresses(host, port, destination).await?;
            let first = found.first().context("no address")?;
            proxy.tunnel(&first.ip().to_string(), port, options.timeout).await
        }
        None if !options.pinned.is_empty() => {
            let found: Vec<SocketAddr> = options
                .pinned
                .iter()
                .filter(|ip| permitted(destination, **ip))
                .map(|ip| SocketAddr::new(*ip, port))
                .collect();
            ensure!(!found.is_empty(), "none of the pinned addresses is allowed for this destination");
            for address in &found {
                firewall::check_ip(host.trim_start_matches('[').trim_end_matches(']'), address.ip())?;
            }
            happy_eyeballs_from(&found, options.timeout, options.bind).await
        }
        None => {
            let found = addresses(host, port, destination).await?;
            happy_eyeballs_from(&found, options.timeout, options.bind).await
        }
    }
}

/// A connection for `scheme://host:port`: TCP, and TLS on top for `https` and `wss`.
pub async fn open(scheme: &str, host: &str, port: u16, destination: Destination, options: &Options) -> Result<Stream> {
    let tcp = tcp(host, port, destination, options).await?;
    match scheme {
        "https" | "wss" => {
            let client = options.tls.clone().unwrap_or_else(crate::tls::client);
            tokio::time::timeout(options.timeout, crate::tls::connect(tcp, host, &client))
                .await
                .context("the TLS handshake took too long")?
        }
        "http" | "ws" => Ok(Stream::Plain(tcp)),
        other => bail!("unsupported scheme {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn families_alternate_starting_with_ipv6() {
        let list: Vec<SocketAddr> =
            ["1.1.1.1:443", "1.0.0.1:443", "[2606:4700::1111]:443"].iter().map(|s| s.parse().unwrap()).collect();
        let out = interleave(&list);
        assert!(out[0].is_ipv6());
        assert_eq!(out[1], "1.1.1.1:443".parse().unwrap());
        assert_eq!(out[2], "1.0.0.1:443".parse().unwrap());
    }

    #[tokio::test]
    async fn a_dead_address_does_not_hold_up_a_live_one() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = listener.local_addr().unwrap();
        // Nothing listens on the discard port of ::1, so the first address fails; the second must still win quickly.
        let dead: SocketAddr = "[::1]:9".parse().unwrap();
        let started = std::time::Instant::now();
        let stream = happy_eyeballs(&[dead, live], Duration::from_secs(5)).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), live);
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
