use super::Client;
use super::wire::Writer;
use anyhow::{Context, Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const INIT: u8 = 1;
const VERSION: u8 = 2;
const OPEN: u8 = 3;
const CLOSE: u8 = 4;
const READ: u8 = 5;
const WRITE: u8 = 6;
const OPENDIR: u8 = 11;
const READDIR: u8 = 12;
const REMOVE: u8 = 13;
const MKDIR: u8 = 14;
const RMDIR: u8 = 15;
const RENAME: u8 = 18;
const STATUS: u8 = 101;
const HANDLE: u8 = 102;
const DATA: u8 = 103;
const NAME: u8 = 104;

const OK: u32 = 0;
const END: u32 = 1;

const FOR_READING: u32 = 0x1;
const FOR_WRITING: u32 = 0x2 | 0x8 | 0x10;

const CHUNK: usize = 32 * 1024;
const PACKET_LIMIT: usize = 512 * 1024;
const FILE_LIMIT: usize = 256 * 1024 * 1024;

pub struct Sftp<S = tokio::io::DuplexStream> {
    stream: S,
    id: u32,
}

fn number(input: &mut &[u8]) -> Result<u32> {
    let (head, tail) = input.split_first_chunk::<4>().context("the SFTP answer is cut short")?;
    *input = tail;
    Ok(u32::from_be_bytes(*head))
}

fn bytes<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let length = number(input)? as usize;
    let (head, tail) = input.split_at_checked(length).context("the SFTP answer is cut short")?;
    *input = tail;
    Ok(head)
}

fn attributes(input: &mut &[u8]) -> Result<()> {
    let flags = number(input)?;
    let mut fixed = 0;
    if flags & 1 != 0 {
        fixed += 8;
    }
    if flags & 2 != 0 {
        fixed += 8;
    }
    if flags & 4 != 0 {
        fixed += 4;
    }
    if flags & 8 != 0 {
        fixed += 8;
    }
    *input = input.get(fixed..).context("the SFTP answer is cut short")?;
    if flags & 0x8000_0000 != 0 {
        for _ in 0..number(input)? {
            bytes(input)?;
            bytes(input)?;
        }
    }
    Ok(())
}

fn failure(body: &[u8]) -> anyhow::Error {
    let mut rest = body;
    let code = number(&mut rest).unwrap_or(u32::MAX);
    let text = bytes(&mut rest).map(|t| String::from_utf8_lossy(t).into_owned()).unwrap_or_default();
    anyhow::anyhow!("SFTP error {code}: {text}")
}

impl Client {
    pub async fn sftp(&self) -> Result<Sftp> {
        let channel = self.open_session().await?;
        channel.subsystem("sftp").await?;
        Sftp::start(channel.into_stream()).await
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Sftp<S> {
    pub async fn start(stream: S) -> Result<Self> {
        let mut this = Self { stream, id: 0 };
        this.write_packet(INIT, &3u32.to_be_bytes()).await?;
        let (kind, _) = this.read_packet().await?;
        ensure!(kind == VERSION, "the server did not answer the SFTP greeting");
        Ok(this)
    }

    async fn write_packet(&mut self, kind: u8, body: &[u8]) -> Result<()> {
        let mut out = (body.len() as u32 + 1).to_be_bytes().to_vec();
        out.push(kind);
        out.extend_from_slice(body);
        self.stream.write_all(&out).await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn read_packet(&mut self) -> Result<(u8, Vec<u8>)> {
        let mut head = [0u8; 5];
        self.stream.read_exact(&mut head).await.context("the SFTP server closed the connection")?;
        let length = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        ensure!((1..=PACKET_LIMIT).contains(&length), "an SFTP packet of {length} bytes");
        let mut body = vec![0; length - 1];
        self.stream.read_exact(&mut body).await?;
        Ok((head[4], body))
    }

    async fn call(&mut self, kind: u8, fields: Vec<u8>) -> Result<(u8, Vec<u8>)> {
        self.id = self.id.wrapping_add(1);
        let mut body = self.id.to_be_bytes().to_vec();
        body.extend_from_slice(&fields);
        self.write_packet(kind, &body).await?;
        let (kind, mut answer) = self.read_packet().await?;
        ensure!(answer.len() >= 4 && answer[..4] == self.id.to_be_bytes(), "an answer to another request");
        answer.drain(..4);
        Ok((kind, answer))
    }

    async fn done(&mut self, kind: u8, fields: Vec<u8>) -> Result<()> {
        let (kind, answer) = self.call(kind, fields).await?;
        ensure!(kind == STATUS, "an unexpected SFTP answer {kind}");
        if number(&mut answer.as_slice())? == OK { Ok(()) } else { Err(failure(&answer)) }
    }

    async fn handle(&mut self, kind: u8, fields: Vec<u8>) -> Result<Vec<u8>> {
        let (kind, answer) = self.call(kind, fields).await?;
        match kind {
            HANDLE => Ok(bytes(&mut answer.as_slice())?.to_vec()),
            STATUS => Err(failure(&answer)),
            other => bail!("an unexpected SFTP answer {other}"),
        }
    }

    async fn close(&mut self, handle: &[u8]) -> Result<()> {
        let mut fields = Writer::new();
        fields.string(handle);
        self.done(CLOSE, fields.finish()).await
    }

    async fn open_file(&mut self, path: &str, flags: u32) -> Result<Vec<u8>> {
        let mut fields = Writer::new();
        fields.string(path.as_bytes()).u32(flags).u32(0);
        self.handle(OPEN, fields.finish()).await
    }

    pub async fn read(&mut self, path: &str) -> Result<Vec<u8>> {
        let handle = self.open_file(path, FOR_READING).await?;
        let mut file = Vec::new();
        loop {
            let mut fields = Writer::new();
            fields.string(&handle);
            let mut fields = fields.finish();
            fields.extend_from_slice(&(file.len() as u64).to_be_bytes());
            fields.extend_from_slice(&(CHUNK as u32).to_be_bytes());
            let (kind, answer) = self.call(READ, fields).await?;
            match kind {
                DATA => {
                    let part = bytes(&mut answer.as_slice())?;
                    ensure!(!part.is_empty() && file.len() + part.len() <= FILE_LIMIT, "the file cannot be read");
                    file.extend_from_slice(part);
                }
                STATUS if number(&mut answer.as_slice())? == END => break,
                STATUS => return Err(failure(&answer)),
                other => bail!("an unexpected SFTP answer {other}"),
            }
        }
        self.close(&handle).await?;
        Ok(file)
    }

    pub async fn write(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let handle = self.open_file(path, FOR_WRITING).await?;
        for (index, part) in data.chunks(CHUNK).enumerate() {
            let mut fields = Writer::new();
            fields.string(&handle);
            let mut fields = fields.finish();
            fields.extend_from_slice(&((index * CHUNK) as u64).to_be_bytes());
            fields.extend_from_slice(&(part.len() as u32).to_be_bytes());
            fields.extend_from_slice(part);
            self.done(WRITE, fields).await?;
        }
        self.close(&handle).await
    }

    pub async fn list(&mut self, path: &str) -> Result<Vec<String>> {
        let mut fields = Writer::new();
        fields.string(path.as_bytes());
        let handle = self.handle(OPENDIR, fields.finish()).await?;
        let mut names = Vec::new();
        loop {
            let mut fields = Writer::new();
            fields.string(&handle);
            let (kind, answer) = self.call(READDIR, fields.finish()).await?;
            match kind {
                NAME => {
                    let mut rest = answer.as_slice();
                    for _ in 0..number(&mut rest)? {
                        let name = String::from_utf8_lossy(bytes(&mut rest)?).into_owned();
                        bytes(&mut rest)?;
                        attributes(&mut rest)?;
                        if name != "." && name != ".." {
                            names.push(name);
                        }
                    }
                    ensure!(names.len() <= 1_000_000, "the folder has too many entries");
                }
                STATUS if number(&mut answer.as_slice())? == END => break,
                STATUS => return Err(failure(&answer)),
                other => bail!("an unexpected SFTP answer {other}"),
            }
        }
        self.close(&handle).await?;
        Ok(names)
    }

    async fn on_path(&mut self, kind: u8, path: &str, attribute_flags: Option<u32>) -> Result<()> {
        let mut fields = Writer::new();
        fields.string(path.as_bytes());
        if let Some(flags) = attribute_flags {
            fields.u32(flags);
        }
        self.done(kind, fields.finish()).await
    }

    pub async fn remove(&mut self, path: &str) -> Result<()> {
        self.on_path(REMOVE, path, None).await
    }

    pub async fn make_folder(&mut self, path: &str) -> Result<()> {
        self.on_path(MKDIR, path, Some(0)).await
    }

    pub async fn remove_folder(&mut self, path: &str) -> Result<()> {
        self.on_path(RMDIR, path, None).await
    }

    pub async fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        let mut fields = Writer::new();
        fields.string(from.as_bytes()).string(to.as_bytes());
        self.done(RENAME, fields.finish()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn answer(server: &mut tokio::io::DuplexStream, kind: u8, body: &[u8]) {
        let mut head = [0u8; 5];
        server.read_exact(&mut head).await.unwrap();
        let mut request = vec![0; u32::from_be_bytes(head[..4].try_into().unwrap()) as usize - 1];
        server.read_exact(&mut request).await.unwrap();
        let id: &[u8] = if head[4] == INIT { &[] } else { &request[..4] };
        let mut out = ((id.len() + body.len() + 1) as u32).to_be_bytes().to_vec();
        out.push(kind);
        out.extend_from_slice(id);
        out.extend_from_slice(body);
        server.write_all(&out).await.unwrap();
    }

    #[tokio::test]
    async fn reads_a_file_until_the_end_status() {
        let (client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            answer(&mut server, VERSION, &[0, 0, 0, 3]).await;
            answer(&mut server, HANDLE, b"\0\0\0\x01h").await;
            answer(&mut server, DATA, b"\0\0\0\x05hello").await;
            answer(&mut server, STATUS, b"\0\0\0\x01\0\0\0\0\0\0\0\0").await;
            answer(&mut server, STATUS, b"\0\0\0\0\0\0\0\0\0\0\0\0").await;
        });
        let mut sftp = Sftp::start(client).await.unwrap();
        assert_eq!(sftp.read("/f").await.unwrap(), b"hello");
    }
}
