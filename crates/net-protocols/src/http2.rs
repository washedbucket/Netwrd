use crate::{BODY_LIMIT, Destination, Lines, Options};
use anyhow::{Context, Result, bail, ensure};
use std::collections::VecDeque;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PUSH_PROMISE: u8 = 5;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;

const END_STREAM: u8 = 0x1;
const ACK: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const PADDED: u8 = 0x8;
const PRIORITY: u8 = 0x20;

const FRAME: usize = 16_384;
const WINDOW: u32 = 4 * 1024 * 1024;
const HEADER_LIMIT: usize = 64 * 1024;

const STATIC: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

#[rustfmt::skip]
const LENGTHS: [u8; 257] = [
    13,23,28,28,28,28,28,28,28,24,30,28,28,30,28,28, 28,28,28,28,28,28,30,28,28,28,28,28,28,28,28,28,
     6,10,10,12,13, 6, 8,11,10,10, 8,11, 8, 6, 6, 6,  5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8,15, 6,12,10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,  7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8,13,19,13,14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,  6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7,15,11,14,13,28,
    20,22,20,20,22,22,22,23,22,23,23,23,23,23,24,23, 24,24,22,23,24,23,23,23,23,21,22,23,22,23,23,24,
    22,21,20,22,22,23,23,21,23,22,22,24,21,22,23,23, 21,21,22,21,23,22,23,23,20,22,22,22,23,22,22,23,
    26,26,20,19,22,23,22,25,26,26,26,27,27,26,24,25, 19,21,26,27,27,26,27,24,21,21,26,26,28,27,27,27,
    20,24,20,21,22,21,21,23,22,22,25,25,24,24,26,23, 26,27,26,26,27,27,27,27,27,28,27,27,27,27,27,26,
    30,
];

fn huffman_decode(input: &[u8]) -> Result<Vec<u8>> {
    let mut symbols: Vec<u16> = (0..257).collect();
    symbols.sort_by_key(|&s| (LENGTHS[s as usize], s));
    let mut count = [0u32; 31];
    LENGTHS.iter().for_each(|&l| count[l as usize] += 1);
    let mut out = Vec::new();
    let (mut code, mut first, mut index, mut length) = (0u32, 0u32, 0u32, 0usize);
    for byte in input {
        for bit in (0..8).rev() {
            code |= u32::from((byte >> bit) & 1);
            length += 1;
            ensure!(length <= 30, "a Huffman code that does not exist");
            if code - first < count[length] {
                let symbol = symbols[(index + code - first) as usize];
                ensure!(symbol < 256, "the end symbol inside a Huffman string");
                out.push(symbol as u8);
                (code, first, index, length) = (0, 0, 0, 0);
            } else {
                index += count[length];
                first = (first + count[length]) << 1;
                code <<= 1;
            }
        }
    }
    let padding = code >> 1;
    ensure!(length <= 7 && padding == (1 << length) - 1, "bad Huffman padding");
    Ok(out)
}

fn integer(input: &mut &[u8], prefix: u8) -> Result<usize> {
    let (&first, mut rest) = input.split_first().context("the header block is cut short")?;
    let max = (1usize << prefix) - 1;
    let mut value = first as usize & max;
    if value == max {
        let mut shift = 0;
        loop {
            let (&byte, tail) = rest.split_first().context("the header block is cut short")?;
            rest = tail;
            value += ((byte & 127) as usize) << shift;
            shift += 7;
            ensure!(shift <= 28, "a number that is too large");
            if byte & 128 == 0 {
                break;
            }
        }
    }
    *input = rest;
    Ok(value)
}

fn string(input: &mut &[u8]) -> Result<String> {
    let huffman = input.first().context("the header block is cut short")? & 128 != 0;
    let length = integer(input, 7)?;
    let (bytes, rest) = input.split_at_checked(length).context("the header block is cut short")?;
    *input = rest;
    let bytes = if huffman { huffman_decode(bytes)? } else { bytes.to_vec() };
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

struct Table {
    entries: VecDeque<(String, String)>,
    size: usize,
    limit: usize,
}

impl Table {
    fn get(&self, index: usize) -> Result<(String, String)> {
        ensure!(index > 0, "header index 0");
        match STATIC.get(index - 1) {
            Some(&(name, value)) => Ok((name.into(), value.into())),
            None => self.entries.get(index - 62).cloned().context("a header index that does not exist"),
        }
    }

    fn evict(&mut self) {
        while self.size > self.limit {
            let Some((name, value)) = self.entries.pop_back() else { break };
            self.size -= name.len() + value.len() + 32;
        }
    }

    fn decode(&mut self, mut input: &[u8]) -> Result<Vec<(String, String)>> {
        let mut headers = Vec::new();
        let mut total = 0;
        while let Some(&first) = input.first() {
            if first & 0x80 != 0 {
                headers.push(self.get(integer(&mut input, 7)?)?);
            } else if first & 0xe0 == 0x20 {
                self.limit = integer(&mut input, 5)?;
                ensure!(self.limit <= 4096, "the server made the header table larger than allowed");
                self.evict();
                continue;
            } else {
                let keep = first & 0x40 != 0;
                let index = integer(&mut input, if keep { 6 } else { 4 })?;
                let name = if index == 0 { string(&mut input)? } else { self.get(index)?.0 };
                let value = string(&mut input)?;
                if keep {
                    self.size += name.len() + value.len() + 32;
                    self.entries.push_front((name.clone(), value.clone()));
                    self.evict();
                }
                headers.push((name, value));
            }
            total += headers.last().map_or(0, |(n, v)| n.len() + v.len());
            ensure!(total <= HEADER_LIMIT, "the headers are too large");
        }
        Ok(headers)
    }
}

fn push_integer(out: &mut Vec<u8>, mut value: usize, prefix: u8, flags: u8) {
    let max = (1usize << prefix) - 1;
    if value < max {
        out.push(flags | value as u8);
        return;
    }
    out.push(flags | max as u8);
    value -= max;
    while value >= 128 {
        out.push(value as u8 | 128);
        value >>= 7;
    }
    out.push(value as u8);
}

fn encode(headers: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in headers {
        out.push(0);
        for text in [name.to_ascii_lowercase().as_str(), value] {
            push_integer(&mut out, text.len(), 7, 0);
            out.extend_from_slice(text.as_bytes());
        }
    }
    out
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub struct Http2 {
    lines: Lines,
    table: Table,
    authority: String,
    scheme: &'static str,
    next: u32,
    send_window: i64,
    initial_window: i64,
}

impl Http2 {
    pub async fn connect(
        host: &str,
        port: u16,
        tls: bool,
        destination: Destination,
        options: &Options,
    ) -> Result<Self> {
        let mut options = options.clone();
        if tls && options.tls.is_none() {
            options.tls = Some(net_tls::tls::client_checking(net_tls::tls::Check::Full, &[b"h2"])?);
        }
        let lines = Lines::open(host, port, tls, destination, &options).await?;
        if tls {
            ensure!(lines.stream.inner.alpn() == Some(b"h2"), "the server does not speak HTTP/2");
        }
        let mut this = Self {
            lines,
            table: Table { entries: VecDeque::new(), size: 0, limit: 4096 },
            authority: format!("{host}:{port}"),
            scheme: if tls { "https" } else { "http" },
            next: 1,
            send_window: 65_535,
            initial_window: 65_535,
        };
        let settings = [&[0, 2, 0, 0, 0, 0, 0, 4][..], &WINDOW.to_be_bytes()].concat();
        this.lines.send(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await?;
        this.frame(SETTINGS, 0, 0, &settings).await?;
        this.frame(WINDOW_UPDATE, 0, 0, &(WINDOW - 65_535).to_be_bytes()).await?;
        Ok(this)
    }

    async fn frame(&mut self, kind: u8, flags: u8, stream: u32, body: &[u8]) -> Result<()> {
        let mut out = Vec::with_capacity(9 + body.len());
        out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(&[kind, flags]);
        out.extend_from_slice(&stream.to_be_bytes());
        out.extend_from_slice(body);
        self.lines.send(&out).await
    }

    async fn read(&mut self) -> Result<(u8, u8, u32, Vec<u8>)> {
        let head = self.lines.exact(9).await?;
        let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        ensure!(length <= FRAME, "a frame larger than allowed");
        let stream = u32::from_be_bytes([head[5] & 127, head[6], head[7], head[8]]);
        Ok((head[3], head[4], stream, self.lines.exact(length).await?))
    }

    async fn connection_frame(&mut self, kind: u8, flags: u8, stream: u32, body: &[u8]) -> Result<()> {
        match kind {
            SETTINGS if flags & ACK == 0 => {
                for setting in body.chunks_exact(6) {
                    let value = i64::from(u32::from_be_bytes(setting[2..6].try_into()?));
                    if setting[..2] == [0, 4] {
                        self.send_window += value - self.initial_window;
                        self.initial_window = value;
                    }
                }
                self.frame(SETTINGS, ACK, 0, &[]).await?;
            }
            PING if flags & ACK == 0 => self.frame(PING, ACK, 0, body).await?,
            WINDOW_UPDATE if stream != 0 && stream == self.next - 2 => {
                self.send_window += i64::from(u32::from_be_bytes(body.try_into()?) & 0x7fff_ffff);
            }
            GOAWAY => bail!("the server is closing the connection"),
            PUSH_PROMISE => bail!("the server pushed although push is off"),
            _ => {}
        }
        Ok(())
    }

    pub async fn request(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<Response> {
        let stream = self.next;
        self.next = stream.checked_add(2).context("the connection has no streams left")?;
        self.send_window = self.initial_window;
        let mut all = vec![
            (":method", method),
            (":scheme", self.scheme),
            (":authority", self.authority.as_str()),
            (":path", path),
        ];
        all.extend_from_slice(headers);
        let block = encode(&all);
        let ends = if body.is_empty() { END_STREAM } else { 0 };
        let parts: Vec<&[u8]> = block.chunks(FRAME).collect();
        for (i, part) in parts.iter().enumerate() {
            let last = if i + 1 == parts.len() { END_HEADERS } else { 0 };
            let (kind, flags) = if i == 0 { (HEADERS, ends | last) } else { (CONTINUATION, last) };
            self.frame(kind, flags, stream, part).await?;
        }

        let mut response = Response { status: 0, headers: Vec::new(), body: Vec::new() };
        let mut rest = body;
        let mut connection_window: i64 = 65_535;
        loop {
            while !rest.is_empty() && self.send_window > 0 && connection_window > 0 {
                let size = rest.len().min(FRAME).min(self.send_window as usize).min(connection_window as usize);
                let (part, tail) = rest.split_at(size);
                self.frame(DATA, if tail.is_empty() { END_STREAM } else { 0 }, stream, part).await?;
                self.send_window -= size as i64;
                connection_window -= size as i64;
                rest = tail;
            }
            let (kind, flags, id, mut payload) = self.read().await?;
            if kind == WINDOW_UPDATE && id == 0 {
                connection_window += i64::from(u32::from_be_bytes(payload.as_slice().try_into()?) & 0x7fff_ffff);
                continue;
            }
            if id != stream || !matches!(kind, DATA | HEADERS | RST_STREAM) {
                self.connection_frame(kind, flags, id, &payload).await?;
                continue;
            }
            ensure!(kind != RST_STREAM, "the server reset the request");
            let received = payload.len() as u32;
            if flags & PADDED != 0 {
                let padding = *payload.first().context("a padded frame with no length")? as usize;
                ensure!(padding < payload.len(), "more padding than payload");
                payload.truncate(payload.len() - padding);
                payload.remove(0);
            }
            if kind == DATA {
                ensure!(response.body.len() + payload.len() <= BODY_LIMIT, "the response is too large");
                response.body.extend_from_slice(&payload);
                if received > 0 {
                    self.frame(WINDOW_UPDATE, 0, 0, &received.to_be_bytes()).await?;
                    if flags & END_STREAM == 0 {
                        self.frame(WINDOW_UPDATE, 0, stream, &received.to_be_bytes()).await?;
                    }
                }
            } else {
                if flags & PRIORITY != 0 {
                    ensure!(payload.len() >= 5, "a header frame that is cut short");
                    payload.drain(..5);
                }
                let mut open = flags & END_HEADERS == 0;
                while open {
                    let (kind, more, id, part) = self.read().await?;
                    ensure!(kind == CONTINUATION && id == stream, "the header block was interrupted");
                    payload.extend_from_slice(&part);
                    ensure!(payload.len() <= HEADER_LIMIT, "the headers are too large");
                    open = more & END_HEADERS == 0;
                }
                for (name, value) in self.table.decode(&payload)? {
                    if name == ":status" {
                        response.status = value.parse().context("not a status")?;
                    } else {
                        response.headers.push((name, value));
                    }
                }
            }
            if flags & END_STREAM != 0 {
                ensure!(response.status >= 200, "the response ended without a status");
                return Ok(response);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hpack_follows_the_rfc_examples() {
        let kraft: u64 = LENGTHS.iter().map(|&l| 1u64 << (30 - l)).sum();
        assert_eq!(kraft, 1 << 30);
        let coded = [0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff];
        assert_eq!(huffman_decode(&coded).unwrap(), b"www.example.com");
        let mut table = Table { entries: VecDeque::new(), size: 0, limit: 4096 };
        let first = [&[0x82, 0x86, 0x84, 0x41, 0x8c][..], &coded].concat();
        assert_eq!(table.decode(&first).unwrap()[3], (":authority".into(), "www.example.com".into()));
        assert_eq!(table.decode(&[0xbe]).unwrap()[0].1, "www.example.com");
        assert_eq!(table.size, 57);
    }

    #[tokio::test]
    async fn gets_a_response_with_a_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(b"\0\0\0\x04\0\0\0\0\0").await.unwrap();
            let mut preface = [0u8; 24];
            socket.read_exact(&mut preface).await.unwrap();
            loop {
                let mut head = [0u8; 9];
                socket.read_exact(&mut head).await.unwrap();
                socket.read_exact(&mut vec![0; head[2] as usize]).await.unwrap();
                if head[3] == HEADERS {
                    break;
                }
            }
            let answer = b"\0\0\x01\x01\x04\0\0\0\x01\x88\0\0\x02\0\x01\0\0\0\x01ok";
            socket.write_all(answer).await.unwrap();
            while socket.read(&mut preface).await.is_ok_and(|n| n > 0) {}
        });
        let options = Options::default();
        let mut client = Http2::connect("127.0.0.1", port, false, Destination::Loopback, &options).await.unwrap();
        let response = client.request("GET", "/", &[], &[]).await.unwrap();
        assert_eq!((response.status, response.body.as_slice()), (200, &b"ok"[..]));
    }
}
