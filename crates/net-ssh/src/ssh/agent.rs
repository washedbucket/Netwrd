//! The SSH agent protocol (draft-miller-ssh-agent), client side: list the agent's keys and ask it to sign. The
//! private keys never leave the agent. On Unix the agent is the socket in `SSH_AUTH_SOCK`; on Windows it is
//! OpenSSH's named pipe.

use super::keys::PublicKey;
use super::wire::{Reader, Writer};
use anyhow::{Context, Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const FAILURE: u8 = 5;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const RSA_SHA2_256: u32 = 2;
const RSA_SHA2_512: u32 = 4;
const MAX_MESSAGE: usize = 256 * 1024;

trait Pipe: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Pipe for T {}

pub struct Agent {
    pipe: Box<dyn Pipe>,
}

/// One key the agent holds.
#[derive(Debug, Clone)]
pub struct Identity {
    pub key: PublicKey,
    pub comment: String,
}

impl Agent {
    /// The user's agent, when one is running.
    pub async fn connect() -> Result<Self> {
        #[cfg(unix)]
        {
            let path = std::env::var_os("SSH_AUTH_SOCK").context("no SSH agent (SSH_AUTH_SOCK is not set)")?;
            let stream = tokio::net::UnixStream::connect(&path).await.with_context(|| {
                format!("the SSH agent at {} did not answer", std::path::Path::new(&path).display())
            })?;
            Ok(Self { pipe: Box::new(stream) })
        }
        #[cfg(windows)]
        {
            let pipe = tokio::net::windows::named_pipe::ClientOptions::new()
                .open(r"\\.\pipe\openssh-ssh-agent")
                .context("the OpenSSH agent service is not running")?;
            Ok(Self { pipe: Box::new(pipe) })
        }
        #[cfg(not(any(unix, windows)))]
        bail!("this system has no SSH agent")
    }

    /// The agent listening on a given Unix socket.
    #[cfg(unix)]
    pub async fn connect_path(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let stream = tokio::net::UnixStream::connect(path.as_ref())
            .await
            .with_context(|| format!("the SSH agent at {} did not answer", path.as_ref().display()))?;
        Ok(Self { pipe: Box::new(stream) })
    }

    async fn ask(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        self.pipe.write_all(&(message.len() as u32).to_be_bytes()).await?;
        self.pipe.write_all(message).await?;
        self.pipe.flush().await?;
        let mut length = [0u8; 4];
        self.pipe.read_exact(&mut length).await.context("the SSH agent closed the connection")?;
        let length = u32::from_be_bytes(length) as usize;
        ensure!((1..=MAX_MESSAGE).contains(&length), "the SSH agent sent a message of {length} bytes");
        let mut answer = vec![0u8; length];
        self.pipe.read_exact(&mut answer).await?;
        Ok(answer)
    }

    pub async fn identities(&mut self) -> Result<Vec<Identity>> {
        let answer = self.ask(&[REQUEST_IDENTITIES]).await?;
        let mut r = Reader::new(&answer);
        ensure!(r.byte()? == IDENTITIES_ANSWER, "the SSH agent did not list its keys");
        let count = r.u32()?;
        let mut out = Vec::new();
        for _ in 0..count.min(1024) {
            let blob = r.string()?;
            let comment = r.text()?;
            // Keys of kinds Cascade cannot use (certificates, security keys) are skipped, not fatal.
            if let Ok(key) = PublicKey::from_blob(blob)
                && matches!(key.algorithm.as_str(), "ssh-ed25519" | "ecdsa-sha2-nistp256" | "ssh-rsa")
            {
                out.push(Identity { key, comment });
            }
        }
        Ok(out)
    }

    /// The agent's SSH signature blob over `data` with `key`.
    pub async fn sign(&mut self, key: &PublicKey, data: &[u8], rsa_sha512: bool) -> Result<Vec<u8>> {
        let flags = if key.algorithm == "ssh-rsa" { if rsa_sha512 { RSA_SHA2_512 } else { RSA_SHA2_256 } } else { 0 };
        let mut request = Writer::message(SIGN_REQUEST);
        request.string(&key.blob).string(data).u32(flags);
        let answer = self.ask(&request.finish()).await?;
        let mut r = Reader::new(&answer);
        match r.byte()? {
            SIGN_RESPONSE => Ok(r.string()?.to_vec()),
            FAILURE => bail!("the SSH agent refused to sign (the key may need confirmation)"),
            other => bail!("the SSH agent answered {other} to a sign request"),
        }
    }
}
