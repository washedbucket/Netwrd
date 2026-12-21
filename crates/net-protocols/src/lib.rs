pub mod ftp;
pub mod http2;
pub mod mail;
pub mod mqtt;
pub mod small;
pub mod xet;

use anyhow::{Context, Result, bail, ensure};
pub use net_address::address::Destination;
pub use net_client::connect::Options;
use net_tls::stream::{Buffered, Stream};

const LINE_LIMIT: usize = 64 * 1024;
pub(crate) const BODY_LIMIT: usize = 256 * 1024 * 1024;

pub struct Lines {
    stream: Buffered<Stream>,
    host: String,
    options: Options,
}

impl Lines {
    pub async fn open(host: &str, port: u16, tls: bool, destination: Destination, options: &Options) -> Result<Self> {
        let scheme = if tls { "https" } else { "http" };
        let stream = net_client::connect::open(scheme, host, port, destination, options).await?;
        Ok(Self { stream: Buffered::new(stream), host: host.into(), options: options.clone() })
    }

    pub fn is_tls(&self) -> bool {
        self.stream.inner.is_tls()
    }

    pub async fn line(&mut self) -> Result<String> {
        let read = self.stream.read_until(b"\n", LINE_LIMIT);
        let bytes = tokio::time::timeout(self.options.timeout, read).await.context("no answer in time")??;
        Ok(String::from_utf8_lossy(&bytes).trim_end_matches(['\r', '\n']).to_string())
    }

    pub async fn exact(&mut self, count: usize) -> Result<Vec<u8>> {
        ensure!(count <= BODY_LIMIT, "the server announced {count} bytes, more than is accepted");
        let read = self.stream.read_exact(count);
        Ok(tokio::time::timeout(self.options.timeout, read).await.context("no answer in time")??)
    }

    pub async fn send(&mut self, bytes: &[u8]) -> Result<()> {
        use tokio::io::AsyncWriteExt;
        let stream = &mut self.stream.inner;
        stream.write_all(bytes).await?;
        stream.flush().await?;
        Ok(())
    }

    pub async fn command(&mut self, command: &str) -> Result<()> {
        ensure!(!command.contains(['\r', '\n', '\0']), "a command may not contain a line break");
        self.send(format!("{command}\r\n").as_bytes()).await
    }

    pub async fn reply(&mut self) -> Result<(u16, String)> {
        let first = self.line().await?;
        let code: u16 = first.get(..3).and_then(|c| c.parse().ok()).context("the server sent no reply code")?;
        let mut text = first.get(4..).unwrap_or_default().to_string();
        if first.as_bytes().get(3) == Some(&b'-') {
            loop {
                let next = self.line().await?;
                let done = next.get(..3) == first.get(..3) && next.as_bytes().get(3) != Some(&b'-');
                text.push('\n');
                text.push_str(next.get(4..).unwrap_or(&next));
                if done {
                    break;
                }
                ensure!(text.len() < LINE_LIMIT, "the reply is too long");
            }
        }
        Ok((code, text))
    }

    pub async fn expect(&mut self, command: &str, class: u16) -> Result<String> {
        self.command(command).await?;
        let (code, text) = self.reply().await?;
        if code / 100 != class {
            let name = command.split(' ').next().unwrap_or_default();
            bail!("{name} failed: {code} {text}");
        }
        Ok(text)
    }

    pub async fn start_tls(self) -> Result<Self> {
        let (stream, leftover) = self.stream.into_parts();
        ensure!(leftover.is_empty(), "the server sent data before the TLS handshake");
        let Stream::Plain(tcp) = stream else { bail!("the connection is already encrypted") };
        let client = self.options.tls.clone().unwrap_or_else(net_tls::tls::client);
        let secure = tokio::time::timeout(self.options.timeout, net_tls::tls::connect(tcp, &self.host, &client))
            .await
            .context("the TLS handshake took too long")??;
        Ok(Self { stream: Buffered::new(secure), host: self.host, options: self.options })
    }

    pub async fn read_to_end(&mut self) -> Result<Vec<u8>> {
        let mut all = Vec::new();
        loop {
            let read = self.stream.read_some(64 * 1024);
            let part = tokio::time::timeout(self.options.timeout, read).await.context("no answer in time")??;
            if part.is_empty() {
                return Ok(all);
            }
            all.extend_from_slice(&part);
            ensure!(all.len() <= BODY_LIMIT, "the answer is larger than is accepted");
        }
    }
}

#[cfg(test)]
pub(crate) mod test {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    pub async fn server(
        greeting: &'static [u8],
        answers: Vec<&'static [u8]>,
    ) -> (u16, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(greeting).await.unwrap();
            let mut seen = Vec::new();
            let mut buffer = [0u8; 4096];
            for answer in answers {
                let n = socket.read(&mut buffer).await.unwrap();
                seen.extend_from_slice(&buffer[..n]);
                socket.write_all(answer).await.unwrap();
            }
            seen
        });
        (port, task)
    }

    #[tokio::test]
    async fn multi_line_replies_and_injection() {
        let (port, _task) = server(b"220-hello\r\n220-more\r\n220 ready\r\n", vec![]).await;
        let mut lines =
            Lines::open("127.0.0.1", port, false, Destination::Loopback, &Options::default()).await.unwrap();
        assert_eq!(lines.reply().await.unwrap(), (220, "hello\nmore\nready".into()));
        assert!(lines.command("RCPT TO:<a>\r\nDATA").await.is_err());
    }
}
