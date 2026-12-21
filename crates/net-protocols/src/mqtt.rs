use crate::{Destination, Lines, Options};
use anyhow::{Result, bail, ensure};

const CONNECT: u8 = 0x10;
const CONNACK: u8 = 0x20;
const PUBLISH: u8 = 0x30;
const PUBACK: u8 = 0x40;
const SUBSCRIBE: u8 = 0x82;
const SUBACK: u8 = 0x90;
const PINGREQ: u8 = 0xc0;
const DISCONNECT: u8 = 0xe0;

fn text(out: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    ensure!(value.len() <= u16::MAX as usize, "a text field is too long");
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

fn packet(kind: u8, body: &[u8]) -> Result<Vec<u8>> {
    ensure!(body.len() < 268_435_456, "the message is too large for MQTT");
    let mut out = vec![kind];
    let mut length = body.len();
    loop {
        let byte = (length % 128) as u8;
        length /= 128;
        out.push(if length > 0 { byte | 128 } else { byte });
        if length == 0 {
            break;
        }
    }
    out.extend_from_slice(body);
    Ok(out)
}

pub struct Message {
    pub topic: String,
    pub payload: Vec<u8>,
}

pub struct Mqtt {
    lines: Lines,
    id: u16,
    waiting: std::collections::VecDeque<Message>,
}

impl Mqtt {
    pub async fn connect(
        host: &str,
        port: u16,
        tls: bool,
        client_id: &str,
        credentials: Option<(&str, &str)>,
        destination: Destination,
        options: &Options,
    ) -> Result<Self> {
        let lines = Lines::open(host, port, tls, destination, options).await?;
        let mut body = Vec::new();
        text(&mut body, b"MQTT")?;
        let flags = if credentials.is_some() { 0xc2 } else { 0x02 };
        body.extend_from_slice(&[4, flags, 0, 60]);
        text(&mut body, client_id.as_bytes())?;
        if let Some((user, password)) = credentials {
            ensure!(
                tls || destination == Destination::Loopback,
                "a password is not sent over an unencrypted connection"
            );
            text(&mut body, user.as_bytes())?;
            text(&mut body, password.as_bytes())?;
        }
        let mut this = Self { lines, id: 0, waiting: Default::default() };
        this.lines.send(&packet(CONNECT, &body)?).await?;
        let (kind, answer) = this.read().await?;
        ensure!(kind & 0xf0 == CONNACK && answer.len() == 2, "the broker did not acknowledge");
        ensure!(answer[1] == 0, "the broker refused the connection (code {})", answer[1]);
        Ok(this)
    }

    async fn read(&mut self) -> Result<(u8, Vec<u8>)> {
        let kind = self.lines.exact(1).await?[0];
        let mut length = 0usize;
        for shift in 0..4 {
            let byte = self.lines.exact(1).await?[0];
            length |= ((byte & 127) as usize) << (7 * shift);
            if byte & 128 == 0 {
                return Ok((kind, self.lines.exact(length).await?));
            }
        }
        bail!("the broker sent a length that is too long");
    }

    fn next_id(&mut self) -> u16 {
        self.id = self.id.checked_add(1).unwrap_or(1);
        self.id
    }

    async fn incoming(&mut self, kind: u8, body: Vec<u8>) -> Result<Option<Message>> {
        if kind & 0xf0 != PUBLISH {
            return Ok(None);
        }
        ensure!(body.len() >= 2, "a publish without a topic");
        let end = 2 + u16::from_be_bytes([body[0], body[1]]) as usize;
        let quality = (kind >> 1) & 3;
        let start = end + if quality > 0 { 2 } else { 0 };
        ensure!(body.len() >= start, "a publish that is cut short");
        if quality == 1 {
            self.lines.send(&packet(PUBACK, &body[end..start])?).await?;
        }
        let topic = String::from_utf8_lossy(&body[2..end]).into_owned();
        Ok(Some(Message { topic, payload: body[start..].to_vec() }))
    }

    async fn acknowledged(&mut self, kind: u8, id: u16) -> Result<Vec<u8>> {
        loop {
            let (got, body) = self.read().await?;
            if got & 0xf0 == kind && body.get(..2) == Some(&id.to_be_bytes()[..]) {
                return Ok(body);
            }
            if let Some(message) = self.incoming(got, body).await? {
                ensure!(self.waiting.len() < 10_000, "too many messages arrived unread");
                self.waiting.push_back(message);
            }
        }
    }

    pub async fn publish(&mut self, topic: &str, payload: &[u8], confirm: bool) -> Result<()> {
        let mut body = Vec::new();
        text(&mut body, topic.as_bytes())?;
        let id = self.next_id();
        if confirm {
            body.extend_from_slice(&id.to_be_bytes());
        }
        body.extend_from_slice(payload);
        self.lines.send(&packet(if confirm { PUBLISH | 2 } else { PUBLISH }, &body)?).await?;
        if confirm {
            self.acknowledged(PUBACK, id).await?;
        }
        Ok(())
    }

    pub async fn subscribe(&mut self, filter: &str) -> Result<()> {
        let id = self.next_id();
        let mut body = id.to_be_bytes().to_vec();
        text(&mut body, filter.as_bytes())?;
        body.push(1);
        self.lines.send(&packet(SUBSCRIBE, &body)?).await?;
        let answer = self.acknowledged(SUBACK, id).await?;
        ensure!(answer.get(2).is_some_and(|&code| code < 0x80), "the broker refused the subscription");
        Ok(())
    }

    pub async fn receive(&mut self) -> Result<Message> {
        if let Some(message) = self.waiting.pop_front() {
            return Ok(message);
        }
        loop {
            let (kind, body) = self.read().await?;
            if let Some(message) = self.incoming(kind, body).await? {
                return Ok(message);
            }
        }
    }

    pub async fn ping(&mut self) -> Result<()> {
        self.lines.send(&packet(PINGREQ, &[])?).await
    }

    pub async fn disconnect(mut self) -> Result<()> {
        self.lines.send(&packet(DISCONNECT, &[])?).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test::server;

    #[tokio::test]
    async fn connects_and_receives_after_subscribing() {
        let answers: Vec<&[u8]> = vec![b"\x20\x02\x00\x00", b"\x30\x05\x00\x01t42\x90\x03\x00\x01\x01"];
        let (port, _task) = server(b"", answers).await;
        let options = Options::default();
        let mut mqtt =
            Mqtt::connect("127.0.0.1", port, false, "t", None, Destination::Loopback, &options).await.unwrap();
        mqtt.subscribe("t").await.unwrap();
        let message = mqtt.receive().await.unwrap();
        assert_eq!((message.topic.as_str(), message.payload.as_slice()), ("t", &b"42"[..]));
        assert_eq!(packet(PUBLISH, &[0; 200]).unwrap()[..3], [0x30, 0xc8, 0x01]);
    }
}
