//! SSH's data encodings (RFC 4251 section 5): bytes, booleans, uint32, strings, mpints and name lists.

use anyhow::{Context, Result, ensure};

#[derive(Default)]
pub struct Writer(Vec<u8>);

impl Writer {
    pub fn new() -> Self {
        Self(Vec::new())
    }

    pub fn message(kind: u8) -> Self {
        Self(vec![kind])
    }

    pub fn byte(&mut self, value: u8) -> &mut Self {
        self.0.push(value);
        self
    }

    pub fn boolean(&mut self, value: bool) -> &mut Self {
        self.byte(value as u8)
    }

    pub fn u32(&mut self, value: u32) -> &mut Self {
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }

    pub fn string(&mut self, value: &[u8]) -> &mut Self {
        self.u32(value.len() as u32);
        self.0.extend_from_slice(value);
        self
    }

    pub fn text(&mut self, value: &str) -> &mut Self {
        self.string(value.as_bytes())
    }

    /// An unsigned big-endian number as an mpint: no leading zeros, and a zero byte first when the top bit is set.
    pub fn mpint(&mut self, value: &[u8]) -> &mut Self {
        let value = mpint_bytes(value);
        if value.first().is_some_and(|b| b & 0x80 != 0) {
            self.u32(value.len() as u32 + 1);
            self.0.push(0);
            self.0.extend_from_slice(value);
        } else {
            self.string(value);
        }
        self
    }

    pub fn names(&mut self, names: &[&str]) -> &mut Self {
        self.text(&names.join(","))
    }

    pub fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.extend_from_slice(bytes);
        self
    }

    pub fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

/// Strips the leading zero bytes of a big-endian number.
pub fn mpint_bytes(value: &[u8]) -> &[u8] {
    let start = value.iter().position(|b| *b != 0).unwrap_or(value.len());
    &value[start..]
}

pub struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        ensure!(self.data.len() - self.at >= count, "an SSH message ended early");
        let out = &self.data[self.at..self.at + count];
        self.at += count;
        Ok(out)
    }

    pub fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn boolean(&mut self) -> Result<bool> {
        Ok(self.byte()? != 0)
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub fn string(&mut self) -> Result<&'a [u8]> {
        let length = self.u32()? as usize;
        self.take(length)
    }

    pub fn text(&mut self) -> Result<String> {
        Ok(String::from_utf8_lossy(self.string()?).into_owned())
    }

    pub fn mpint(&mut self) -> Result<&'a [u8]> {
        self.string()
    }

    pub fn names(&mut self) -> Result<Vec<String>> {
        let text = self.text()?;
        Ok(if text.is_empty() { Vec::new() } else { text.split(',').map(str::to_string).collect() })
    }

    pub fn rest(&mut self) -> &'a [u8] {
        let out = &self.data[self.at..];
        self.at = self.data.len();
        out
    }
}

/// The first of the client's names the server also lists (RFC 4253 section 7.1).
pub fn choose(client: &[&str], server: &[String], what: &str) -> Result<String> {
    client
        .iter()
        .find(|name| server.iter().any(|s| s == *name))
        .map(|name| name.to_string())
        .with_context(|| format!("the server offers no {what} Cascade supports (it offers {})", server.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mpints_follow_rfc_4251() {
        // The examples from RFC 4251 section 5.
        assert_eq!(Writer::new().mpint(&[]).finish(), [0, 0, 0, 0]);
        assert_eq!(
            Writer::new().mpint(&[0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7]).finish(),
            [0, 0, 0, 8, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7]
        );
        assert_eq!(Writer::new().mpint(&[0x00, 0x80]).finish(), [0, 0, 0, 2, 0, 0x80]);
        let mut reader = Reader::new(&[0, 0, 0, 3, b'a', b',', b'b', 1]);
        assert_eq!(reader.names().unwrap(), ["a", "b"]);
        assert!(reader.boolean().unwrap());
        assert!(reader.byte().is_err());
    }
}
