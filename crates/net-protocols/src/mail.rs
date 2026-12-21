use crate::{BODY_LIMIT, Destination, Lines, Options};
use anyhow::{Context, Result, bail, ensure};
use extras::encoding::base64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Security {
    Plain,
    StartTls,
    Tls,
}

fn may_send_password(lines: &Lines, destination: Destination) -> Result<()> {
    ensure!(
        lines.is_tls() || destination == Destination::Loopback,
        "a password is not sent over an unencrypted connection"
    );
    Ok(())
}

pub fn dot_stuffed(message: &str) -> String {
    let mut out = String::with_capacity(message.len() + 64);
    for line in message.lines() {
        if line.starts_with('.') {
            out.push('.');
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str(".\r\n");
    out
}

pub struct Smtp {
    lines: Lines,
    destination: Destination,
}

impl Smtp {
    pub async fn connect(
        host: &str,
        port: u16,
        security: Security,
        destination: Destination,
        options: &Options,
    ) -> Result<Self> {
        let mut lines = Lines::open(host, port, security == Security::Tls, destination, options).await?;
        let (code, text) = lines.reply().await?;
        ensure!(code == 220, "the server is not ready: {code} {text}");
        lines.expect("EHLO localhost", 2).await?;
        if security == Security::StartTls {
            lines.expect("STARTTLS", 2).await?;
            lines = lines.start_tls().await?;
            lines.expect("EHLO localhost", 2).await?;
        }
        Ok(Self { lines, destination })
    }

    pub async fn login(&mut self, user: &str, password: &str) -> Result<()> {
        may_send_password(&self.lines, self.destination)?;
        let secret = base64(format!("\0{user}\0{password}").as_bytes());
        self.lines.expect(&format!("AUTH PLAIN {secret}"), 2).await?;
        Ok(())
    }

    pub async fn send(&mut self, from: &str, to: &[&str], message: &str) -> Result<()> {
        ensure!(!to.is_empty(), "no recipient");
        self.lines.expect(&format!("MAIL FROM:<{from}>"), 2).await?;
        for recipient in to {
            self.lines.expect(&format!("RCPT TO:<{recipient}>"), 2).await?;
        }
        self.lines.expect("DATA", 3).await?;
        self.lines.send(dot_stuffed(message).as_bytes()).await?;
        let (code, text) = self.lines.reply().await?;
        ensure!(code / 100 == 2, "the message was refused: {code} {text}");
        Ok(())
    }

    pub async fn quit(mut self) -> Result<()> {
        self.lines.expect("QUIT", 2).await.map(drop)
    }
}

pub struct Pop3 {
    lines: Lines,
    destination: Destination,
}

impl Pop3 {
    pub async fn connect(
        host: &str,
        port: u16,
        security: Security,
        destination: Destination,
        options: &Options,
    ) -> Result<Self> {
        let lines = Lines::open(host, port, security == Security::Tls, destination, options).await?;
        let mut this = Self { lines, destination };
        this.ok().await?;
        if security == Security::StartTls {
            this.command("STLS").await?;
            this.lines = this.lines.start_tls().await?;
        }
        Ok(this)
    }

    async fn ok(&mut self) -> Result<String> {
        let line = self.lines.line().await?;
        match line.strip_prefix("+OK") {
            Some(rest) => Ok(rest.trim_start().to_string()),
            None => bail!("the server refused: {line}"),
        }
    }

    async fn command(&mut self, command: &str) -> Result<String> {
        self.lines.command(command).await?;
        self.ok().await
    }

    async fn block(&mut self) -> Result<String> {
        let mut out = String::new();
        loop {
            let line = self.lines.line().await?;
            if line == "." {
                return Ok(out);
            }
            out.push_str(line.strip_prefix('.').unwrap_or(&line));
            out.push('\n');
            ensure!(out.len() <= BODY_LIMIT, "the message is larger than is accepted");
        }
    }

    pub async fn login(&mut self, user: &str, password: &str) -> Result<()> {
        may_send_password(&self.lines, self.destination)?;
        self.command(&format!("USER {user}")).await?;
        self.command(&format!("PASS {password}")).await?;
        Ok(())
    }

    pub async fn list(&mut self) -> Result<Vec<(u32, u64)>> {
        self.command("LIST").await?;
        let block = self.block().await?;
        Ok(block
            .lines()
            .filter_map(|line| {
                let (number, size) = line.split_once(' ')?;
                Some((number.parse().ok()?, size.trim().parse().ok()?))
            })
            .collect())
    }

    pub async fn retrieve(&mut self, number: u32) -> Result<String> {
        self.command(&format!("RETR {number}")).await?;
        self.block().await
    }

    pub async fn delete(&mut self, number: u32) -> Result<()> {
        self.command(&format!("DELE {number}")).await.map(drop)
    }

    pub async fn quit(mut self) -> Result<()> {
        self.command("QUIT").await.map(drop)
    }
}

#[derive(Debug, Default)]
pub struct Answer {
    pub lines: Vec<String>,
    pub literals: Vec<Vec<u8>>,
}

pub struct Imap {
    lines: Lines,
    destination: Destination,
    tag: u32,
}

fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

impl Imap {
    pub async fn connect(
        host: &str,
        port: u16,
        security: Security,
        destination: Destination,
        options: &Options,
    ) -> Result<Self> {
        let mut lines = Lines::open(host, port, security == Security::Tls, destination, options).await?;
        let greeting = lines.line().await?;
        ensure!(greeting.starts_with("* OK") || greeting.starts_with("* PREAUTH"), "not ready: {greeting}");
        let mut this = Self { lines, destination, tag: 0 };
        if security == Security::StartTls {
            this.command("STARTTLS").await?;
            this.lines = this.lines.start_tls().await?;
        }
        Ok(this)
    }

    pub async fn command(&mut self, command: &str) -> Result<Answer> {
        self.tag += 1;
        let tag = format!("a{}", self.tag);
        self.lines.command(&format!("{tag} {command}")).await?;
        let mut answer = Answer::default();
        let mut total = 0usize;
        loop {
            let line = self.lines.line().await?;
            total += line.len();
            if let Some(result) = line.strip_prefix(&tag).and_then(|r| r.strip_prefix(' ')) {
                let name = command.split(' ').next().unwrap_or_default();
                ensure!(result.starts_with("OK"), "{name} failed: {result}");
                return Ok(answer);
            }
            let literal = line.strip_suffix('}').and_then(|l| l.rsplit_once('{')).and_then(|(_, n)| n.parse().ok());
            answer.lines.push(line);
            if let Some(length) = literal {
                let bytes = self.lines.exact(length).await?;
                total += bytes.len();
                answer.literals.push(bytes);
            }
            ensure!(total <= BODY_LIMIT, "the answer is larger than is accepted");
        }
    }

    pub async fn login(&mut self, user: &str, password: &str) -> Result<()> {
        may_send_password(&self.lines, self.destination)?;
        self.command(&format!("LOGIN {} {}", quoted(user), quoted(password))).await.map(drop)
    }

    pub async fn select(&mut self, mailbox: &str) -> Result<u32> {
        let answer = self.command(&format!("SELECT {}", quoted(mailbox))).await?;
        answer
            .lines
            .iter()
            .find_map(|l| l.strip_prefix("* ")?.strip_suffix(" EXISTS")?.parse().ok())
            .context("the server did not say how many messages there are")
    }

    pub async fn fetch(&mut self, number: u32) -> Result<Vec<u8>> {
        let mut answer = self.command(&format!("FETCH {number} BODY.PEEK[]")).await?;
        answer.literals.pop().context("no such message")
    }

    pub async fn logout(mut self) -> Result<()> {
        self.command("LOGOUT").await.map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test::server;

    async fn loopback_smtp(port: u16) -> Smtp {
        Smtp::connect("127.0.0.1", port, Security::Plain, Destination::Loopback, &Options::default()).await.unwrap()
    }

    #[tokio::test]
    async fn smtp_sends_a_dot_stuffed_message() {
        let answers: Vec<&[u8]> =
            vec![b"250-host\r\n250 OK\r\n", b"250 OK\r\n", b"250 OK\r\n", b"354 go\r\n", b"250 queued\r\n"];
        let (port, task) = server(b"220 hi\r\n", answers).await;
        let mut smtp = loopback_smtp(port).await;
        smtp.send("a@x.test", &["b@x.test"], "Subject: t\n\n.hidden").await.unwrap();
        let seen = String::from_utf8(task.await.unwrap()).unwrap();
        assert!(seen.contains("RCPT TO:<b@x.test>\r\n"));
        assert!(seen.ends_with("\r\n..hidden\r\n.\r\n"));
    }

    #[tokio::test]
    async fn imap_reads_a_literal() {
        let answers: Vec<&[u8]> = vec![b"* 1 FETCH (BODY[] {5}\r\nhello)\r\na1 OK done\r\n"];
        let (port, _task) = server(b"* OK ready\r\n", answers).await;
        let options = Options::default();
        let mut imap =
            Imap::connect("127.0.0.1", port, Security::Plain, Destination::Loopback, &options).await.unwrap();
        assert_eq!(imap.fetch(1).await.unwrap(), b"hello");
    }
}
