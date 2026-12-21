use crate::{BODY_LIMIT, Destination, Lines, Options};
use anyhow::{Context, Result, bail, ensure};
use net_client::connect::addresses;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;

async fn ask(host: &str, port: u16, tls: bool, line: &str, to: Destination, options: &Options) -> Result<Vec<u8>> {
    let mut lines = Lines::open(host, port, tls, to, options).await?;
    lines.command(line).await?;
    lines.read_to_end().await
}

pub async fn http09(host: &str, port: u16, path: &str, to: Destination, options: &Options) -> Result<Vec<u8>> {
    ensure!(path.starts_with('/') && !path.contains(' '), "not a request path: {path}");
    ask(host, port, false, &format!("GET {path}"), to, options).await
}

pub async fn gopher(host: &str, port: u16, selector: &str, to: Destination, options: &Options) -> Result<Vec<u8>> {
    ask(host, port, false, selector, to, options).await
}

pub async fn gemini(url: &str, to: Destination, options: &Options) -> Result<(String, Vec<u8>)> {
    let rest = url.strip_prefix("gemini://").context("not a gemini address")?;
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().context("not a port")?),
        None => (authority, 1965),
    };
    let answer = ask(host, port, true, url, to, options).await?;
    let end = answer.windows(2).position(|w| w == b"\r\n").context("no status line")?;
    Ok((String::from_utf8_lossy(&answer[..end]).into_owned(), answer[end + 2..].to_vec()))
}

pub async fn whois(host: &str, query: &str, to: Destination, options: &Options) -> Result<String> {
    Ok(String::from_utf8_lossy(&ask(host, 43, false, query, to, options).await?).into_owned())
}

pub async fn dict(host: &str, port: u16, word: &str, to: Destination, options: &Options) -> Result<String> {
    ensure!(!word.contains(['"', '\\']), "not a word");
    let mut lines = Lines::open(host, port, false, to, options).await?;
    lines.reply().await?;
    lines.command(&format!("DEFINE * \"{word}\"")).await?;
    let mut out = String::new();
    loop {
        let line = lines.line().await?;
        match line.get(..3) {
            Some("250") => return Ok(out),
            Some("150" | "151") => {}
            Some("550" | "552" | "501" | "502") => bail!("{line}"),
            _ => {
                out.push_str(&line);
                out.push('\n');
                ensure!(out.len() <= BODY_LIMIT, "the answer is larger than is accepted");
            }
        }
    }
}

pub fn telnet_filter(input: &[u8]) -> (Vec<u8>, Vec<u8>) {
    const IAC: u8 = 255;
    let (mut text, mut answer) = (Vec::new(), Vec::new());
    let mut bytes = input.iter().copied();
    while let Some(byte) = bytes.next() {
        if byte != IAC {
            text.push(byte);
            continue;
        }
        match bytes.next() {
            Some(IAC) => text.push(IAC),
            Some(verb @ 251..=254) => {
                if let Some(option) = bytes.next() {
                    match verb {
                        253 => answer.extend_from_slice(&[IAC, 252, option]),
                        251 => answer.extend_from_slice(&[IAC, 254, option]),
                        _ => {}
                    }
                }
            }
            Some(250) => {
                let mut previous = 0;
                for next in bytes.by_ref() {
                    if previous == IAC && next == 240 {
                        break;
                    }
                    previous = next;
                }
            }
            _ => {}
        }
    }
    (text, answer)
}

async fn udp(host: &str, port: u16, to: Destination) -> Result<(UdpSocket, std::net::SocketAddr)> {
    let server = *addresses(host, port, to).await?.first().context("no address")?;
    let socket = UdpSocket::bind(if server.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).await?;
    Ok((socket, server))
}

pub async fn tftp_get(host: &str, port: u16, path: &str, to: Destination) -> Result<Vec<u8>> {
    ensure!(!path.contains('\0'), "not a file name");
    let (socket, server) = udp(host, port, to).await?;
    let mut last = [&[0, 1], path.as_bytes(), b"\0octet\0"].concat();
    let (mut peer, mut file, mut block) = (server, Vec::new(), 1u16);
    socket.send_to(&last, peer).await?;
    let mut buffer = [0u8; 1024];
    let mut misses = 0;
    loop {
        let Ok(received) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buffer)).await else {
            misses += 1;
            ensure!(misses < 5, "the TFTP server stopped answering");
            socket.send_to(&last, peer).await?;
            continue;
        };
        let (n, from) = received?;
        if from.ip() != server.ip() || (block > 1 && from != peer) || n < 4 {
            continue;
        }
        let number = u16::from_be_bytes([buffer[2], buffer[3]]);
        match buffer[1] {
            3 if number == block => {
                peer = from;
                misses = 0;
                file.extend_from_slice(&buffer[4..n]);
                ensure!(file.len() <= BODY_LIMIT, "the file is larger than is accepted");
                last = vec![0, 4, buffer[2], buffer[3]];
                socket.send_to(&last, peer).await?;
                if n - 4 < 512 {
                    return Ok(file);
                }
                block = block.wrapping_add(1);
            }
            5 => bail!("TFTP error: {}", String::from_utf8_lossy(&buffer[4..n]).trim_end_matches('\0')),
            _ => {}
        }
    }
}

pub async fn ntp_time(host: &str, to: Destination) -> Result<SystemTime> {
    let (socket, server) = udp(host, 123, to).await?;
    socket.connect(server).await?;
    let mut packet = [0u8; 48];
    packet[0] = 0x23;
    socket.send(&packet).await?;
    let n = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut packet)).await.context("no NTP answer")??;
    ensure!(n == 48 && packet[0] & 7 == 4 && packet[1] != 0, "not a usable NTP answer");
    let seconds = u32::from_be_bytes(packet[40..44].try_into()?) as u64;
    let fraction = u32::from_be_bytes(packet[44..48].try_into()?) as u64;
    let unix = seconds.checked_sub(2_208_988_800).context("a time before 1970")?;
    Ok(UNIX_EPOCH + Duration::new(unix, ((fraction * 1_000_000_000) >> 32) as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telnet_options_are_declined() {
        let (text, answer) = telnet_filter(b"\xff\xfd\x01hi\xff\xfb\x03\xff\xff\xff\xfa\x18\x01\xff\xf0!");
        assert_eq!(text, b"hi\xff!");
        assert_eq!(answer, b"\xff\xfc\x01\xff\xfe\x03");
    }

    #[tokio::test]
    async fn tftp_reads_two_blocks() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buffer = [0u8; 600];
            let (_, client) = server.recv_from(&mut buffer).await.unwrap();
            for (number, size) in [(1u8, 512usize), (2, 3)] {
                let block = [&[0, 3, 0, number][..], &vec![number; size]].concat();
                server.send_to(&block, client).await.unwrap();
                server.recv_from(&mut buffer).await.unwrap();
            }
        });
        let file = tftp_get("127.0.0.1", port, "f", Destination::Loopback).await.unwrap();
        assert_eq!(file.len(), 515);
    }
}
