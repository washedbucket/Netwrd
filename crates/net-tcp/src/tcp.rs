//! TCP the Happy Eyeballs way (RFC 8305), over addresses that were already checked.

use anyhow::{Result, bail};
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;

/// How long to wait before starting the next address (RFC 8305 recommends 250 ms).
pub const STAGGER: Duration = Duration::from_millis(250);

/// IPv6 first when there is one, then the families alternate (RFC 8305 section 4).
pub fn interleave(addresses: &[SocketAddr]) -> Vec<SocketAddr> {
    let (mut six, mut four): (Vec<_>, Vec<_>) = addresses.iter().copied().partition(SocketAddr::is_ipv6);
    six.dedup();
    four.dedup();
    let mut out = Vec::with_capacity(addresses.len());
    let (mut a, mut b) = (six.into_iter(), four.into_iter());
    loop {
        match (a.next(), b.next()) {
            (None, None) => break,
            (x, y) => out.extend(x.into_iter().chain(y)),
        }
    }
    out
}

/// Connects to the first address that answers, racing them with [`STAGGER`] between starts.
pub async fn happy_eyeballs(addresses: &[SocketAddr], timeout: Duration) -> Result<TcpStream> {
    happy_eyeballs_from(addresses, timeout, None).await
}

async fn connect_from(address: SocketAddr, bind: Option<IpAddr>) -> std::io::Result<TcpStream> {
    let Some(local) = bind else { return TcpStream::connect(address).await };
    let socket = if address.is_ipv6() { tokio::net::TcpSocket::new_v6()? } else { tokio::net::TcpSocket::new_v4()? };
    socket.bind(SocketAddr::new(local, 0))?;
    socket.connect(address).await
}

/// Happy Eyeballs from a chosen local address; addresses of the other family than `bind` are skipped.
pub async fn happy_eyeballs_from(
    addresses: &[SocketAddr],
    timeout: Duration,
    bind: Option<IpAddr>,
) -> Result<TcpStream> {
    let addresses: Vec<SocketAddr> =
        addresses.iter().copied().filter(|a| bind.is_none_or(|b| b.is_ipv6() == a.is_ipv6())).collect();
    let addresses = &addresses[..];
    let ordered = interleave(addresses);
    if ordered.is_empty() {
        bail!("there is no address to connect to");
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let mut pending = FuturesUnordered::new();
    let mut next = 0;
    let mut last_error = None;
    loop {
        if next < ordered.len() {
            let address = ordered[next];
            next += 1;
            pending.push(async move { (address, connect_from(address, bind).await) });
        }
        if pending.is_empty() {
            break;
        }
        let more = next < ordered.len();
        tokio::select! {
            Some((address, result)) = pending.next() => match result {
                Ok(stream) => {
                    stream.set_nodelay(true)?;
                    return Ok(stream);
                }
                Err(error) => last_error = Some(anyhow::Error::new(error).context(format!("could not connect to {address}"))),
            },
            _ = tokio::time::sleep(STAGGER), if more => {}
            _ = tokio::time::sleep_until(deadline) => bail!("connecting took longer than {} seconds", timeout.as_secs()),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("could not connect")))
}
