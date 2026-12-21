use crate::{Destination, Lines, Options};
use anyhow::{Context, Result, bail};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Security {
    Plain,
    Explicit,
    Implicit,
}

pub struct Ftp {
    control: Lines,
    host: String,
    secure: bool,
    destination: Destination,
    options: Options,
}

impl Ftp {
    pub async fn connect(
        host: &str,
        port: u16,
        security: Security,
        destination: Destination,
        options: &Options,
    ) -> Result<Self> {
        let mut control = Lines::open(host, port, security == Security::Implicit, destination, options).await?;
        let (code, text) = control.reply().await?;
        if code != 220 {
            bail!("the server is not ready: {code} {text}");
        }
        if security == Security::Explicit {
            control.expect("AUTH TLS", 2).await?;
            control = control.start_tls().await?;
        }
        let secure = security != Security::Plain;
        Ok(Self { control, host: host.into(), secure, destination, options: options.clone() })
    }

    pub async fn login(&mut self, user: &str, password: &str) -> Result<()> {
        self.control.command(&format!("USER {user}")).await?;
        let (code, text) = self.control.reply().await?;
        match code {
            230 => {}
            331 => drop(self.control.expect(&format!("PASS {password}"), 2).await?),
            _ => bail!("login failed: {code} {text}"),
        }
        if self.secure {
            self.control.expect("PBSZ 0", 2).await?;
            self.control.expect("PROT P", 2).await?;
        }
        self.control.expect("TYPE I", 2).await?;
        Ok(())
    }

    async fn data(&mut self, command: &str) -> Result<Lines> {
        let answer = self.control.expect("EPSV", 2).await?;
        let port: u16 = answer.split('|').nth(3).and_then(|p| p.parse().ok()).context("no passive port")?;
        let mut data = Lines::open(&self.host, port, false, self.destination, &self.options).await?;
        self.control.expect(command, 1).await?;
        if self.secure {
            data = data.start_tls().await?;
        }
        Ok(data)
    }

    async fn finished(&mut self) -> Result<()> {
        let (code, text) = self.control.reply().await?;
        if code / 100 != 2 {
            bail!("the transfer failed: {code} {text}");
        }
        Ok(())
    }

    async fn fetch(&mut self, command: &str) -> Result<Vec<u8>> {
        let mut data = self.data(command).await?;
        let body = data.read_to_end().await?;
        drop(data);
        self.finished().await?;
        Ok(body)
    }

    pub async fn list(&mut self, path: &str) -> Result<String> {
        let command = format!("LIST {path}");
        Ok(String::from_utf8_lossy(&self.fetch(command.trim_end()).await?).into_owned())
    }

    pub async fn download(&mut self, path: &str) -> Result<Vec<u8>> {
        self.fetch(&format!("RETR {path}")).await
    }

    pub async fn upload(&mut self, path: &str, body: &[u8]) -> Result<()> {
        let mut data = self.data(&format!("STOR {path}")).await?;
        data.send(body).await?;
        drop(data);
        self.finished().await
    }

    pub async fn quit(mut self) -> Result<()> {
        self.control.expect("QUIT", 2).await.map(drop)
    }
}
