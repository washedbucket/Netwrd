//! TLS 1.3 (RFC 8446), written here: the handshake, the record layer and the certificate checks, on the ciphers in
//! `extras`. The key exchange is X25519, or P-256 or P-384 when the server asks for it with a retry; the
//! records are sealed with ChaCha20-Poly1305 or AES-GCM; the server proves itself with an RSA or ECDSA certificate
//! that must lead to a trusted root. Tickets the server hands out are kept in `Config::tickets`, and the next
//! connection to the same host resumes with one (always with a fresh key exchange as well).
//!
//! Servers without TLS 1.3 get TLS 1.2 (`legacy`), with forward-secret key exchange and the same ciphers only.
//!
//! What is left out, each with the error a server that needs it gets: TLS 1.1 and older, P-521 and the
//! finite-field groups, early data, and client certificates (an empty one is sent when asked).
//! The server side is in `server`: one P-256 or RSA certificate, the same ciphers.

mod legacy;
mod num;
mod server;
pub mod sig;
pub mod x509;

pub use server::{ServerConfig, accept, speaks_tls13};

use extras::aes::AesGcm;
use extras::zeroize::Zeroize;
use extras::{chacha, x25519};
use sig::{Hash, Scheme};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x509::{Anchor, Certificate, Host};

/// How much of the server's certificate is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    /// The chain up to a trusted root, and that the certificate names the host.
    Full,
    /// The chain up to a trusted root, whatever host it names.
    Chain,
    /// Encryption only. The handshake signature is still checked, so the session is with whoever holds the
    /// certificate's key; only who that is goes unchecked.
    Nothing,
}

/// What a client brings to every connection.
#[derive(Clone)]
pub struct Config {
    pub anchors: Arc<Vec<Anchor>>,
    /// Application protocols offered through ALPN, most wanted first.
    pub alpn: Vec<Vec<u8>>,
    pub check: Check,
    /// Tickets servers handed out, for resuming with a shorter handshake (no certificate, no signature).
    pub tickets: Arc<Tickets>,
}

/// What resuming a session needs: the key the ticket stands for, and the server's certificate from the first
/// connection.
struct Ticket {
    hash: Hash,
    psk: Vec<u8>,
    ticket: Vec<u8>,
    age_add: u32,
    issued: std::time::Instant,
    lifetime: u32,
    certificate: Vec<u8>,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.psk.zeroize();
    }
}

/// The newest ticket for each host. Each is used once, so connections cannot be linked by it.
#[derive(Default)]
pub struct Tickets(std::sync::Mutex<std::collections::HashMap<String, Ticket>>);

impl Tickets {
    /// How many hosts tickets are kept for; the oldest go first.
    const KEPT: usize = 256;

    fn take(&self, host: &str) -> Option<Ticket> {
        let ticket = self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(host)?;
        // Seven days at most, whatever the server says (RFC 8446 section 4.6.1).
        (ticket.issued.elapsed().as_secs() < ticket.lifetime.min(604_800) as u64).then_some(ticket)
    }

    fn keep(&self, host: String, ticket: Ticket) {
        let mut all = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if all.len() >= Self::KEPT
            && !all.contains_key(&host)
            && let Some(oldest) = all.iter().min_by_key(|(_, t)| t.issued).map(|(h, _)| h.clone())
        {
            all.remove(&oldest);
        }
        all.insert(host, ticket);
    }
}

const HANDSHAKE: u8 = 22;
const APPLICATION: u8 = 23;
const ALERT: u8 = 21;
const CHANGE_CIPHER: u8 = 20;
/// The most plaintext one record carries.
const FRAGMENT: usize = 16384;
/// The most a sealed record may carry: the plaintext, its type byte, padding and the tag.
const MAX_SEALED: usize = FRAGMENT + 256;
/// The largest handshake message accepted; certificate chains are the big ones.
const MAX_MESSAGE: usize = 1 << 20;
/// Records sealed with one key before it is replaced, far below the limit of either cipher.
const REKEY_AFTER: u64 = 1 << 23;

fn bad(text: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text.into())
}

#[derive(Clone, Copy, PartialEq)]
enum Cipher {
    Aes128,
    Aes256,
    ChaCha,
}

#[derive(Clone, Copy)]
struct Suite {
    id: u16,
    cipher: Cipher,
    hash: Hash,
}

const SUITES: [Suite; 3] = [
    Suite { id: 0x1301, cipher: Cipher::Aes128, hash: Hash::Sha256 },
    Suite { id: 0x1302, cipher: Cipher::Aes256, hash: Hash::Sha384 },
    Suite { id: 0x1303, cipher: Cipher::ChaCha, hash: Hash::Sha256 },
];

#[allow(clippy::large_enum_variant)]
enum Sealer {
    Aes(AesGcm),
    ChaCha([u8; 32]),
}

/// One direction's key: the cipher, the fixed part of the nonce and the count of records sealed with it.
struct Keys {
    sealer: Sealer,
    iv: [u8; 12],
    sequence: u64,
    /// TLS 1.2 framing: the record keeps its own type, AES-GCM carries eight bytes of nonce in the open.
    legacy: bool,
}

impl Drop for Keys {
    fn drop(&mut self) {
        if let Sealer::ChaCha(key) = &mut self.sealer {
            key.zeroize();
        }
        self.iv.zeroize();
    }
}

/// HKDF-Expand-Label of RFC 8446 section 7.1.
fn expand_label(hash: Hash, secret: &[u8], label: &str, context: &[u8], length: usize) -> Vec<u8> {
    let mut info = Vec::with_capacity(10 + label.len() + context.len());
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push(6 + label.len() as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    // HKDF-Expand: each block is the HMAC of the one before, the info and a counter.
    let (mut out, mut block) = (Vec::with_capacity(length), Vec::new());
    let mut counter = 1u8;
    while out.len() < length {
        block = hash.hmac(secret, &[&block, &info, &[counter]]);
        out.extend_from_slice(&block);
        counter += 1;
    }
    out.truncate(length);
    out
}

impl Keys {
    fn new(suite: Suite, secret: &[u8]) -> Keys {
        let mut key =
            expand_label(suite.hash, secret, "key", &[], if suite.cipher == Cipher::Aes128 { 16 } else { 32 });
        let iv = expand_label(suite.hash, secret, "iv", &[], 12);
        let sealer = match suite.cipher {
            Cipher::Aes128 => Sealer::Aes(AesGcm::new_128(key[..].try_into().expect("16 bytes"))),
            Cipher::Aes256 => Sealer::Aes(AesGcm::new(key[..].try_into().expect("32 bytes"))),
            Cipher::ChaCha => Sealer::ChaCha(key[..].try_into().expect("32 bytes")),
        };
        key.zeroize();
        Keys { sealer, iv: iv[..].try_into().expect("12 bytes"), sequence: 0, legacy: false }
    }

    /// Keys for TLS 1.2 from a slice of its key block: the key, and four (AES-GCM) or twelve (ChaCha20) bytes
    /// of fixed nonce.
    fn legacy(cipher: Cipher, key: &[u8], fixed: &[u8]) -> Keys {
        let sealer = match cipher {
            Cipher::Aes128 => Sealer::Aes(AesGcm::new_128(key.try_into().expect("16 bytes"))),
            Cipher::Aes256 => Sealer::Aes(AesGcm::new(key.try_into().expect("32 bytes"))),
            Cipher::ChaCha => Sealer::ChaCha(key.try_into().expect("32 bytes")),
        };
        let mut iv = [0u8; 12];
        iv[..fixed.len()].copy_from_slice(fixed);
        Keys { sealer, iv, sequence: 0, legacy: true }
    }

    /// The nonce and the authenticated header of a TLS 1.2 record of `length` plaintext bytes.
    fn legacy_parts(&mut self, kind: u8, length: usize) -> ([u8; 12], [u8; 13]) {
        let count = self.sequence.to_be_bytes();
        let mut nonce = self.iv;
        match self.sealer {
            Sealer::Aes(_) => nonce[4..].copy_from_slice(&count),
            Sealer::ChaCha(_) => nonce[4..].iter_mut().zip(count).for_each(|(byte, c)| *byte ^= c),
        }
        let mut header = [0u8; 13];
        header[..8].copy_from_slice(&count);
        header[8..].copy_from_slice(&[kind, 3, 3, (length >> 8) as u8, length as u8]);
        self.sequence += 1;
        (nonce, header)
    }

    fn nonce(&mut self) -> [u8; 12] {
        let mut nonce = self.iv;
        for (byte, count) in nonce[4..].iter_mut().zip(self.sequence.to_be_bytes()) {
            *byte ^= count;
        }
        self.sequence += 1;
        nonce
    }

    /// Appends one sealed record holding `data` of the given type to `out`.
    fn seal(&mut self, kind: u8, data: &[u8], out: &mut Vec<u8>) {
        if self.legacy {
            let (nonce, header) = self.legacy_parts(kind, data.len());
            let explicit = if matches!(self.sealer, Sealer::Aes(_)) { 8 } else { 0 };
            let length = explicit + data.len() + 16;
            out.extend_from_slice(&[kind, 3, 3, (length >> 8) as u8, length as u8]);
            out.extend_from_slice(&nonce[12 - explicit..]);
            let start = out.len();
            out.extend_from_slice(data);
            let tag = match &self.sealer {
                Sealer::Aes(aes) => aes.seal_in_place(&nonce, &header, &mut out[start..]),
                Sealer::ChaCha(key) => chacha::seal_in_place(key, &nonce, &header, &mut out[start..]),
            };
            out.extend_from_slice(&tag);
            return;
        }
        let length = data.len() + 1 + 16;
        let header = [APPLICATION, 3, 3, (length >> 8) as u8, length as u8];
        out.extend_from_slice(&header);
        let start = out.len();
        out.extend_from_slice(data);
        out.push(kind);
        let nonce = self.nonce();
        let tag = match &self.sealer {
            Sealer::Aes(aes) => aes.seal_in_place(&nonce, &header, &mut out[start..]),
            Sealer::ChaCha(key) => chacha::seal_in_place(key, &nonce, &header, &mut out[start..]),
        };
        out.extend_from_slice(&tag);
    }

    /// Opens a sealed record where it is and returns its real type and where in `body` its data starts and ends.
    fn open(&mut self, header: &[u8; 5], body: &mut [u8]) -> io::Result<(u8, usize, usize)> {
        const CHANGED: &str = "a TLS record was changed on the way or sealed with another key";
        if self.legacy {
            let explicit = if matches!(self.sealer, Sealer::Aes(_)) { 8 } else { 0 };
            let end = body
                .len()
                .checked_sub(16)
                .filter(|end| *end >= explicit && *end - explicit <= FRAGMENT)
                .ok_or_else(|| bad("a TLS record has the wrong length"))?;
            let (mut nonce, header) = self.legacy_parts(header[0], end - explicit);
            let (front, tag) = body.split_at_mut(end);
            let (sent_nonce, data) = front.split_at_mut(explicit);
            nonce[12 - explicit..].copy_from_slice(sent_nonce);
            let opened = match &self.sealer {
                Sealer::Aes(aes) => aes.open_in_place(&nonce, &header, data, tag),
                Sealer::ChaCha(key) => chacha::open_in_place(key, &nonce, &header, data, tag),
            };
            return if opened { Ok((header[8], explicit, end)) } else { Err(bad(CHANGED)) };
        }
        let split = body.len().checked_sub(16).ok_or_else(|| bad("a TLS record is too short"))?;
        let (data, tag) = body.split_at_mut(split);
        let nonce = self.nonce();
        let opened = match &self.sealer {
            Sealer::Aes(aes) => aes.open_in_place(&nonce, header, data, tag),
            Sealer::ChaCha(key) => chacha::open_in_place(key, &nonce, header, data, tag),
        };
        if !opened {
            return Err(bad(CHANGED));
        }
        // The data is followed by its type and then any number of zero bytes of padding.
        let end = data.iter().rposition(|b| *b != 0).ok_or_else(|| bad("a TLS record has no content type"))?;
        if end > FRAGMENT {
            return Err(bad("a TLS record is too long"));
        }
        Ok((data[end], 0, end))
    }
}

fn alert_error(body: &[u8]) -> io::Error {
    let what = match body.get(1) {
        Some(10) => "unexpected message",
        Some(20) => "bad record MAC",
        Some(40) => "handshake failure (no cipher suite or key exchange in common)",
        Some(42) => "bad certificate",
        Some(47) => "illegal parameter",
        Some(48) => "unknown certificate authority",
        Some(50) => "decode error",
        Some(51) => "decrypt error",
        Some(70) => "protocol version (the server does not speak TLS 1.3)",
        Some(80) => "internal error",
        Some(109) => "missing extension",
        Some(112) => "unrecognized name",
        Some(116) => "certificate required",
        Some(120) => "no application protocol in common",
        _ => "an alert",
    };
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        format!("the TLS server refused the connection: {what} (alert {})", body.get(1).copied().unwrap_or(0)),
    )
}

/// A reader over one handshake message's fields; every read is checked against what is left.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, count: usize) -> io::Result<&'a [u8]> {
        if self.0.len() < count {
            return Err(bad("a TLS handshake message is cut short"));
        }
        let (head, rest) = self.0.split_at(count);
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> io::Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    /// A field with a length prefix of `width` bytes.
    fn block(&mut self, width: usize) -> io::Result<&'a [u8]> {
        let length = self.take(width)?.iter().fold(0usize, |n, b| (n << 8) | *b as usize);
        self.take(length)
    }

    fn done(&self) -> io::Result<()> {
        if self.0.is_empty() { Ok(()) } else { Err(bad("a TLS handshake message has bytes left over")) }
    }
}

/// Appends a field with a length prefix of `width` bytes, filled in by `fill`.
fn with_length(out: &mut Vec<u8>, width: usize, fill: impl FnOnce(&mut Vec<u8>)) {
    let start = out.len();
    out.resize(start + width, 0);
    fill(out);
    let length = out.len() - start - width;
    for i in 0..width {
        out[start + i] = (length >> (8 * (width - 1 - i))) as u8;
    }
}

/// `share` is the key share's group (29 X25519, 23 P-256) and key; `cookie` is echoed from a HelloRetryRequest.
/// With `ticket`, the pre_shared_key extension comes last with a binder of zeros, which `bind` fills in.
fn client_hello(
    host: &Host,
    config: &Config,
    random: &[u8; 32],
    session: &[u8; 32],
    share: (u16, &[u8]),
    cookie: Option<&[u8]>,
    ticket: Option<&Ticket>,
) -> Vec<u8> {
    let mut out = vec![1];
    with_length(&mut out, 3, |out| {
        out.extend_from_slice(&[3, 3]);
        out.extend_from_slice(random);
        out.push(32);
        out.extend_from_slice(session);
        // ChaCha20 first where the processor has no AES instructions, AES first where it has.
        let order: [u16; 9] = if extras::aes::accelerated() {
            [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8]
        } else {
            [0x1303, 0x1301, 0x1302, 0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc02c, 0xc030]
        };
        with_length(out, 2, |out| order.iter().for_each(|id| out.extend_from_slice(&id.to_be_bytes())));
        out.extend_from_slice(&[1, 0]);
        with_length(out, 2, |out| {
            let mut extension = |kind: u16, fill: &dyn Fn(&mut Vec<u8>)| {
                out.extend_from_slice(&kind.to_be_bytes());
                with_length(out, 2, |out| fill(out));
            };
            if let Host::Name(name) = host {
                extension(0, &|out| {
                    with_length(out, 2, |out| {
                        out.push(0);
                        with_length(out, 2, |out| out.extend_from_slice(name.trim_end_matches('.').as_bytes()));
                    })
                });
            }
            // supported_versions: TLS 1.3, then 1.2 for servers that have nothing newer.
            extension(43, &|out| out.extend_from_slice(&[4, 3, 4, 3, 3]));
            // supported_groups: X25519, then P-256 and P-384 for servers without it; the first key share is X25519.
            extension(10, &|out| out.extend_from_slice(&[0, 6, 0, 29, 0, 23, 0, 24]));
            // For TLS 1.2: uncompressed points, the extended master secret and no renegotiation.
            extension(11, &|out| out.extend_from_slice(&[1, 0]));
            extension(23, &|_| {});
            extension(0xff01, &|out| out.push(0));
            extension(51, &|out| {
                with_length(out, 2, |out| {
                    out.extend_from_slice(&share.0.to_be_bytes());
                    with_length(out, 2, |out| out.extend_from_slice(share.1));
                })
            });
            if let Some(cookie) = cookie {
                extension(44, &|out| with_length(out, 2, |out| out.extend_from_slice(cookie)));
            }
            // signature_algorithms: for the handshake signature and for the certificates.
            extension(13, &|out| {
                with_length(out, 2, |out| {
                    for scheme in [0x0403u16, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0603] {
                        out.extend_from_slice(&scheme.to_be_bytes());
                    }
                })
            });
            if !config.alpn.is_empty() {
                extension(16, &|out| {
                    with_length(out, 2, |out| {
                        config.alpn.iter().for_each(|name| with_length(out, 1, |out| out.extend_from_slice(name)))
                    })
                });
            }
            if let Some(ticket) = ticket {
                // psk_key_exchange_modes: only with a fresh key exchange, so a stolen ticket opens nothing past.
                extension(45, &|out| out.extend_from_slice(&[1, 1]));
                extension(41, &|out| {
                    with_length(out, 2, |out| {
                        with_length(out, 2, |out| out.extend_from_slice(&ticket.ticket));
                        let age = (ticket.issued.elapsed().as_millis() as u32).wrapping_add(ticket.age_add);
                        out.extend_from_slice(&age.to_be_bytes());
                    });
                    with_length(out, 2, |out| {
                        with_length(out, 1, |out| out.resize(out.len() + ticket.hash.length(), 0))
                    });
                });
            }
        });
    });
    out
}

/// The early secret of a ticket's key.
fn early_secret(ticket: &Ticket) -> Vec<u8> {
    ticket.hash.hmac(&vec![0u8; ticket.hash.length()], &[&ticket.psk])
}

/// Fills in the binder at the end of `hello`: a MAC with the ticket's key over `before` (the transcript ahead
/// of this hello, after a retry) and the hello up to the binders.
fn bind(hello: &mut [u8], before: &[u8], ticket: &Ticket) {
    let hash = ticket.hash;
    let binders = 2 + 1 + hash.length();
    let early = early_secret(ticket);
    let mut binder_key = expand_label(hash, &early, "res binder", &hash.digest(&[]), hash.length());
    let finished = expand_label(hash, &binder_key, "finished", &[], hash.length());
    binder_key.zeroize();
    let at = hello.len() - binders;
    let binder = hash.hmac(&finished, &[&hash.digest(&[before, &hello[..at]])]);
    let end = hello.len();
    hello[end - hash.length()..].copy_from_slice(&binder);
}

fn random_failed(e: extras::random::Error) -> io::Error {
    io::Error::other(format!("the operating system random source failed: {e}"))
}

/// A one-connection key-exchange key on group 29 (X25519), 23 (P-256) or 24 (P-384).
struct Ephemeral {
    group: u16,
    secret: Vec<u8>,
}

impl Drop for Ephemeral {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl Ephemeral {
    /// A new key and its public half.
    fn new(group: u16) -> io::Result<(Ephemeral, Vec<u8>)> {
        // The secret goes straight into a buffer that is wiped on drop.
        let mut key = Ephemeral { group, secret: Vec::new() };
        let public = match group {
            29 => {
                key.secret = vec![0u8; 32];
                extras::random::fill(&mut key.secret).map_err(random_failed)?;
                x25519::public_key(key.secret[..].try_into().expect("32 bytes")).to_vec()
            }
            23 => {
                let (mut secret, public) = extras::p256::generate().map_err(random_failed)?;
                key.secret = secret.to_vec();
                secret.zeroize();
                public.to_vec()
            }
            24 => {
                let (mut secret, public) = extras::p256::p384::generate().map_err(random_failed)?;
                key.secret = secret.to_vec();
                secret.zeroize();
                public.to_vec()
            }
            _ => return Err(bad("a key exchange group that is not supported")),
        };
        Ok((key, public))
    }

    /// The length of a public key of `group`, or `None` for a group not supported.
    fn key_length(group: u16) -> Option<usize> {
        match group {
            29 => Some(32),
            23 => Some(65),
            24 => Some(97),
            _ => None,
        }
    }

    /// The shared secret with the peer's public key, or `None` when that key is not valid.
    fn agree(&self, theirs: &[u8]) -> Option<Vec<u8>> {
        match self.group {
            29 => x25519::multiply_point(self.secret[..].try_into().ok()?, theirs.try_into().ok()?).map(|s| s.to_vec()),
            23 => extras::p256::agree(self.secret[..].try_into().ok()?, theirs).map(|s| s.to_vec()),
            _ => extras::p256::p384::agree(self.secret[..].try_into().ok()?, theirs).map(|s| s.to_vec()),
        }
    }
}

/// The ServerHello random that marks a request to retry with other parameters.
const RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11,
    0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// What the server's hello settled.
enum Hello {
    /// TLS 1.3: the cipher suite, the server's key share, and whether it took the ticket.
    Modern(Suite, Vec<u8>, bool),
    /// TLS 1.3 HelloRetryRequest: the suite, the group the server wants and its cookie.
    Retry(Suite, u16, Option<Vec<u8>>),
    Legacy(legacy::Hello),
}

/// `group` is the key share group that was sent.
fn server_hello(
    body: &[u8],
    session: &[u8; 32],
    config: &Config,
    group: u16,
    offered_ticket: bool,
) -> io::Result<Hello> {
    let mut fields = Fields(body);
    let legacy_version = fields.u16()?;
    let random: [u8; 32] = fields.take(32)?.try_into().expect("32 bytes");
    let retry = random == RETRY;
    let echoed = fields.block(1)?;
    let id = fields.u16()?;
    if fields.u8()? != 0 {
        return Err(bad("the TLS server chose compression"));
    }
    let mut extensions = if fields.0.is_empty() { Fields(&[]) } else { Fields(fields.block(2)?) };
    fields.done()?;
    let (mut version, mut share, mut extended, mut alpn) = (legacy_version, None, false, None);
    let (mut others, mut cookie, mut wanted, mut resumed) = (false, None, None, false);
    while !extensions.0.is_empty() {
        let (kind, mut value) = (extensions.u16()?, Fields(extensions.block(2)?));
        match kind {
            43 => version = value.u16()?,
            // A retry names only the group.
            51 if retry => wanted = Some(value.u16()?),
            44 if retry => cookie = Some(value.block(2)?.to_vec()),
            // Only one ticket is offered, so the only identity the server can pick is the first.
            41 if !retry && offered_ticket => {
                if value.u16()? != 0 {
                    return Err(bad("the TLS server took a ticket that was not offered"));
                }
                resumed = true;
            }
            51 => {
                if value.u16()? != group {
                    return Err(bad("the TLS server chose a key exchange that was not offered"));
                }
                let key = value.block(2)?;
                if Some(key.len()) != Ephemeral::key_length(group) {
                    return Err(bad("the TLS server's key share has the wrong length"));
                }
                share = Some(key.to_vec());
            }
            23 => extended = true,
            16 => {
                let mut list = Fields(value.block(2)?);
                let name = list.block(1)?;
                list.done()?;
                if !config.alpn.iter().any(|offered| offered == name) {
                    return Err(bad("the TLS server chose an application protocol that was not offered"));
                }
                alpn = Some(name.to_vec());
            }
            // Renegotiation is never started here, so the server's answer must be empty too.
            0xff01 => {
                if value.0 != [0] {
                    return Err(bad("the TLS server's renegotiation information is not empty"));
                }
            }
            _ => others = true,
        }
    }
    match version {
        0x0304 => {
            if echoed != session {
                return Err(bad("the TLS server answered another session"));
            }
            if extended || alpn.is_some() || others {
                return Err(bad("the TLS server sent an extension that does not belong in its hello"));
            }
            let suite = *SUITES
                .iter()
                .find(|s| s.id == id)
                .ok_or_else(|| bad("the TLS server chose a cipher suite that was not offered"))?;
            if retry {
                return match wanted {
                    Some(wanted @ (23 | 24)) if group == 29 => Ok(Hello::Retry(suite, wanted, cookie)),
                    _ => Err(bad("the TLS server asked to retry with a key exchange that is not supported")),
                };
            }
            Ok(Hello::Modern(suite, share.ok_or_else(|| bad("the TLS server sent no key share"))?, resumed))
        }
        0x0303 if !retry => {
            // A server that knows TLS 1.3 marks its random when it is pushed down to 1.2; an attacker stripping
            // the newer version from the client's hello cannot remove the mark.
            if random[24..] == *b"DOWNGRD\x01" || random[24..] == *b"DOWNGRD\x00" {
                return Err(bad("the TLS connection was pushed down to an older version on the way"));
            }
            let (cipher, hash, rsa) =
                legacy::suite(id).ok_or_else(|| bad("the TLS server chose a cipher suite that was not offered"))?;
            Ok(Hello::Legacy(legacy::Hello { random, cipher, hash, rsa, extended, alpn }))
        }
        _ => Err(bad("the TLS server speaks neither TLS 1.3 nor TLS 1.2")),
    }
}

/// The plain and sealed halves of the connection during the handshake: reads whole handshake messages.
struct Wire<S> {
    io: S,
    /// Bytes of handshake messages that arrived but were not handed out yet.
    pending: Vec<u8>,
    read: Option<Keys>,
    /// TLS 1.2: the keys the server's ChangeCipherSpec turns on.
    next_read: Option<Keys>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Wire<S> {
    async fn record(&mut self) -> io::Result<(u8, Vec<u8>)> {
        loop {
            let mut header = [0u8; 5];
            self.io.read_exact(&mut header).await?;
            let length = u16::from_be_bytes([header[3], header[4]]) as usize;
            if length > MAX_SEALED {
                return Err(bad("a TLS record is too long (is this a TLS server?)"));
            }
            let mut body = vec![0u8; length];
            self.io.read_exact(&mut body).await?;
            match (header[0], &mut self.read) {
                // In TLS 1.2 this turns the server's keys on, and must come between messages; in TLS 1.3
                // servers send it for old middleboxes' sake and it means nothing.
                (CHANGE_CIPHER, None) if body == [1] && self.next_read.is_some() => {
                    if !self.pending.is_empty() {
                        return Err(bad("the TLS server changed keys in the middle of a message"));
                    }
                    self.read = self.next_read.take();
                    continue;
                }
                (CHANGE_CIPHER, _) if body == [1] => continue,
                (kind, Some(keys)) if kind == APPLICATION || keys.legacy => {
                    let (kind, start, end) = keys.open(&header, &mut body)?;
                    body.truncate(end);
                    body.drain(..start);
                    return Ok((kind, body));
                }
                (ALERT | HANDSHAKE, None) => return Ok((header[0], body)),
                _ => return Err(bad("an unexpected TLS record arrived during the handshake")),
            }
        }
    }

    /// The next handshake message: its type and its body. `transcript` gets the whole message.
    async fn message(&mut self, transcript: &mut Vec<u8>) -> io::Result<(u8, Vec<u8>)> {
        loop {
            if self.pending.len() >= 4 {
                let length = u32::from_be_bytes([0, self.pending[1], self.pending[2], self.pending[3]]) as usize;
                if length > MAX_MESSAGE {
                    return Err(bad("a TLS handshake message is too long"));
                }
                if self.pending.len() >= 4 + length {
                    let message: Vec<u8> = self.pending.drain(..4 + length).collect();
                    transcript.extend_from_slice(&message);
                    return Ok((message[0], message[4..].to_vec()));
                }
            }
            match self.record().await? {
                (HANDSHAKE, body) if !body.is_empty() => self.pending.extend_from_slice(&body),
                (ALERT, body) => return Err(alert_error(&body)),
                _ => return Err(bad("an unexpected TLS record arrived during the handshake")),
            }
        }
    }
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// A TLS 1.3 connection over `S`, after the handshake.
pub struct Stream<S> {
    io: S,
    suite: Suite,
    read: Keys,
    write: Keys,
    /// The secrets the next keys of each direction come from.
    read_secret: Vec<u8>,
    write_secret: Vec<u8>,
    /// Sealed bytes as they arrive, until a whole record is there.
    incoming: Vec<u8>,
    /// Opened data not yet handed to the reader, from `taken` on.
    plain: Vec<u8>,
    taken: usize,
    /// Handshake messages after the handshake (tickets, key updates), until one is whole.
    late: Vec<u8>,
    /// Sealed bytes not yet written to `io`, from `sent` on.
    outgoing: Vec<u8>,
    sent: usize,
    closed: bool,
    closing: bool,
    alpn: Option<Vec<u8>>,
    certificate: Vec<u8>,
    /// The secret tickets' keys come from, and where to keep them (clients only).
    resumption: Vec<u8>,
    tickets: Option<(Arc<Tickets>, String)>,
}

impl<S> Drop for Stream<S> {
    fn drop(&mut self) {
        self.resumption.zeroize();
        self.read_secret.zeroize();
        self.write_secret.zeroize();
        self.plain.zeroize();
    }
}

/// Does the handshake on a connected `io` and returns the encrypted stream.
pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(io: S, host: &str, config: &Config) -> io::Result<Stream<S>> {
    let host = Host::parse(host);
    let mut random = [0u8; 32];
    let mut session = [0u8; 32];
    for buffer in [&mut random, &mut session] {
        extras::random::fill(buffer).map_err(random_failed)?;
    }
    let (mut ephemeral, public) = Ephemeral::new(29)?;
    // Tickets are kept per host and per list of application protocols, since a session keeps its protocol.
    let ticket_key = format!(
        "{name}|{alpn:?}",
        name = match &host {
            Host::Name(name) => name.clone(),
            Host::Address(bytes) => format!("{bytes:?}"),
        },
        alpn = config.alpn
    );
    let ticket = config.tickets.take(&ticket_key);
    let mut transcript = client_hello(&host, config, &random, &session, (29, &public), None, ticket.as_ref());
    if let Some(ticket) = &ticket {
        bind(&mut transcript, &[], ticket);
    }
    let mut wire = Wire { io, pending: Vec::new(), read: None, next_read: None };
    let mut first = vec![HANDSHAKE, 3, 1];
    with_length(&mut first, 2, |out| out.extend_from_slice(&transcript));
    wire.io.write_all(&first).await?;

    let (kind, body) = wire.message(&mut transcript).await?;
    if kind != 2 {
        return Err(bad("the TLS server did not answer with its hello"));
    }
    let (suite, share, resumed) = match server_hello(&body, &session, config, 29, ticket.is_some())? {
        Hello::Modern(suite, share, resumed) => (suite, share, resumed),
        Hello::Legacy(hello) => {
            return legacy::finish(wire, transcript, &host, config, &random, ephemeral, hello).await;
        }
        Hello::Retry(suite, wanted, cookie) => {
            // RFC 8446 section 4.4.1: the first hello is replaced by its hash, then the retry and a new hello.
            let retry_length = 4 + body.len();
            let first_hello = &transcript[..transcript.len() - retry_length];
            let mut rewritten = vec![254, 0, 0, suite.hash.length() as u8];
            rewritten.extend_from_slice(&suite.hash.digest(&[first_hello]));
            rewritten.extend_from_slice(&transcript[transcript.len() - retry_length..]);
            let public;
            (ephemeral, public) = Ephemeral::new(wanted)?;
            // The ticket goes again only when its hash is the suite's.
            let ticket = ticket.as_ref().filter(|t| t.hash == suite.hash);
            let mut hello =
                client_hello(&host, config, &random, &session, (wanted, &public), cookie.as_deref(), ticket);
            if let Some(ticket) = ticket {
                bind(&mut hello, &rewritten, ticket);
            }
            let mut record = vec![HANDSHAKE, 3, 3];
            with_length(&mut record, 2, |out| out.extend_from_slice(&hello));
            wire.io.write_all(&record).await?;
            rewritten.extend_from_slice(&hello);
            transcript = rewritten;
            let (kind, body) = wire.message(&mut transcript).await?;
            match (kind, server_hello(&body, &session, config, wanted, ticket.is_some())?) {
                (2, Hello::Modern(again, share, resumed)) if again.id == suite.id => (suite, share, resumed),
                _ => return Err(bad("the TLS server did not answer the retried hello as it asked")),
            }
        }
    };
    let hash = suite.hash;
    let resumed = match (&ticket, resumed) {
        (Some(ticket), true) if ticket.hash == hash => Some(ticket),
        (_, false) => None,
        _ => return Err(bad("the TLS server took the ticket with a cipher suite of another hash")),
    };
    let mut shared = ephemeral.agree(&share).ok_or_else(|| bad("the TLS server's key share is not valid"))?;
    drop(ephemeral);

    // The key schedule of RFC 8446 section 7.1.
    let zeros = vec![0u8; hash.length()];
    let empty = hash.digest(&[]);
    let derive = |secret: &[u8], label: &str, transcript: &[u8]| {
        expand_label(hash, secret, label, &hash.digest(&[transcript]), hash.length())
    };
    let early = match resumed {
        Some(ticket) => early_secret(ticket),
        None => hash.hmac(&zeros, &[&zeros]),
    };
    let mut handshake = hash.hmac(&expand_label(hash, &early, "derived", &empty, hash.length()), &[&shared]);
    shared.zeroize();
    let mut client_secret = derive(&handshake, "c hs traffic", &transcript);
    let mut server_secret = derive(&handshake, "s hs traffic", &transcript);
    let mut master = hash.hmac(&expand_label(hash, &handshake, "derived", &empty, hash.length()), &[&zeros]);
    handshake.zeroize();
    wire.read = Some(Keys::new(suite, &server_secret));
    let mut write = Keys::new(suite, &client_secret);

    // The server's encrypted flight: extensions, perhaps a request for a client certificate, its certificate,
    // its signature over everything so far, and its Finished.
    let (kind, body) = wire.message(&mut transcript).await?;
    if kind != 8 {
        return Err(bad("the TLS server did not send its extensions"));
    }
    let mut alpn = None;
    let mut fields = Fields(&body);
    let mut extensions = Fields(fields.block(2)?);
    fields.done()?;
    while !extensions.0.is_empty() {
        let (kind, mut value) = (extensions.u16()?, Fields(extensions.block(2)?));
        if kind == 16 {
            let mut list = Fields(value.block(2)?);
            let name = list.block(1)?;
            list.done()?;
            if !config.alpn.iter().any(|offered| offered == name) {
                return Err(bad("the TLS server chose an application protocol that was not offered"));
            }
            alpn = Some(name.to_vec());
        }
    }
    let mut requested = None;
    let certificate = match resumed {
        // The server proved itself when the ticket was issued; its Finished now proves it holds the ticket.
        Some(ticket) => ticket.certificate.clone(),
        None => {
            let (mut kind, mut body) = wire.message(&mut transcript).await?;
            if kind == 13 {
                requested = Some(Fields(&body).block(1)?.to_vec());
                (kind, body) = wire.message(&mut transcript).await?;
            }
            if kind != 11 {
                return Err(bad("the TLS server did not send its certificate"));
            }
            let mut fields = Fields(&body);
            fields.block(1)?;
            let mut entries = Fields(fields.block(3)?);
            fields.done()?;
            let mut chain = Vec::new();
            while !entries.0.is_empty() {
                chain.push(entries.block(3)?);
                entries.block(2)?;
            }
            let parsed: Vec<Certificate<'_>> =
                chain.iter().map(|der| Certificate::parse(der)).collect::<Result<_, _>>().map_err(bad)?;
            let leaf = parsed.first().ok_or_else(|| bad("the TLS server sent no certificate"))?;
            if config.check != Check::Nothing {
                x509::verify_chain(&parsed, &config.anchors, now()).map_err(bad)?;
            }
            if config.check == Check::Full && !leaf.names(&host) {
                return Err(bad("the server's certificate is for another name"));
            }
            let signed_to = transcript.len();
            let (kind, body) = wire.message(&mut transcript).await?;
            if kind != 15 {
                return Err(bad("the TLS server did not sign the handshake"));
            }
            let mut fields = Fields(&body);
            let scheme = match fields.u16()? {
                0x0403 => Scheme::Ecdsa(Hash::Sha256),
                0x0503 => Scheme::Ecdsa(Hash::Sha384),
                0x0804 => Scheme::RsaPss(Hash::Sha256),
                0x0805 => Scheme::RsaPss(Hash::Sha384),
                0x0806 => Scheme::RsaPss(Hash::Sha512),
                _ => return Err(bad("the TLS server signed the handshake with a scheme that was not offered")),
            };
            // TLS 1.3 ties each ECDSA scheme to one curve.
            if let (sig::Key::Ec { curve, .. }, Scheme::Ecdsa(with)) = (&leaf.key, scheme)
                && (*curve == sig::Curve::P256) != (with == Hash::Sha256)
            {
                return Err(bad("the TLS server's signature scheme does not fit its key"));
            }
            let signature = fields.block(2)?;
            fields.done()?;
            let mut signed = vec![0x20u8; 64];
            signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
            signed.extend_from_slice(&hash.digest(&[&transcript[..signed_to]]));
            sig::verify(&leaf.key, scheme, &signed, signature)
                .map_err(|why| bad(format!("the TLS server could not prove it holds its certificate's key: {why}")))?;
            chain[0].to_vec()
        }
    };
    let finished_to = transcript.len();
    let (kind, body) = wire.message(&mut transcript).await?;
    let expected = hash.hmac(
        &expand_label(hash, &server_secret, "finished", &[], hash.length()),
        &[&hash.digest(&[&transcript[..finished_to]])],
    );
    if kind != 20 || !sig::same(&body, &expected) {
        return Err(bad("the TLS handshake was changed on the way"));
    }
    if !wire.pending.is_empty() {
        return Err(bad("the TLS server sent data before the handshake ended"));
    }
    let client_application = derive(&master, "c ap traffic", &transcript);
    let server_application = derive(&master, "s ap traffic", &transcript);

    // The client's flight: the change-cipher record old middleboxes expect, an empty certificate when one was
    // asked for, and Finished.
    let mut out = vec![CHANGE_CIPHER, 3, 3, 0, 1, 1];
    if let Some(context) = requested {
        let mut message = vec![11];
        with_length(&mut message, 3, |m| {
            with_length(m, 1, |m| m.extend_from_slice(&context));
            m.extend_from_slice(&[0, 0, 0]);
        });
        transcript.extend_from_slice(&message);
        write.seal(HANDSHAKE, &message, &mut out);
    }
    let verify =
        hash.hmac(&expand_label(hash, &client_secret, "finished", &[], hash.length()), &[&hash.digest(&[&transcript])]);
    let mut message = vec![20];
    with_length(&mut message, 3, |m| m.extend_from_slice(&verify));
    write.seal(HANDSHAKE, &message, &mut out);
    transcript.extend_from_slice(&message);
    wire.io.write_all(&out).await?;
    wire.io.flush().await?;
    client_secret.zeroize();
    server_secret.zeroize();
    let resumption = derive(&master, "res master", &transcript);
    master.zeroize();

    Ok(Stream {
        io: wire.io,
        suite,
        read: Keys::new(suite, &server_application),
        write: Keys::new(suite, &client_application),
        read_secret: server_application,
        write_secret: client_application,
        incoming: Vec::new(),
        plain: Vec::new(),
        taken: 0,
        late: Vec::new(),
        outgoing: Vec::new(),
        sent: 0,
        closed: false,
        closing: false,
        alpn,
        certificate,
        resumption,
        tickets: Some((config.tickets.clone(), ticket_key)),
    })
}

impl<S> Stream<S> {
    pub fn get_ref(&self) -> &S {
        &self.io
    }

    /// The application protocol the server chose through ALPN.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// The server's certificate, as DER.
    pub fn peer_certificate(&self) -> &[u8] {
        &self.certificate
    }

    /// Keeps a NewSessionTicket for the next connection to the same host.
    fn keep_ticket(&mut self, body: &[u8]) -> io::Result<()> {
        let mut fields = Fields(body);
        let lifetime = u32::from_be_bytes(fields.take(4)?.try_into().expect("4 bytes"));
        let age_add = u32::from_be_bytes(fields.take(4)?.try_into().expect("4 bytes"));
        let nonce = fields.block(1)?;
        let ticket = fields.block(2)?;
        fields.block(2)?;
        fields.done()?;
        if let Some((tickets, host)) = &self.tickets
            && lifetime > 0
            && !ticket.is_empty()
        {
            let hash = self.suite.hash;
            let psk = expand_label(hash, &self.resumption, "resumption", nonce, hash.length());
            tickets.keep(
                host.clone(),
                Ticket {
                    hash,
                    psk,
                    ticket: ticket.to_vec(),
                    age_add,
                    issued: std::time::Instant::now(),
                    lifetime,
                    certificate: self.certificate.clone(),
                },
            );
        }
        Ok(())
    }

    /// Replaces this side's sending key with the next one, telling the server first.
    fn rekey_write(&mut self) {
        self.write.seal(HANDSHAKE, &[24, 0, 0, 1, 0], &mut self.outgoing);
        let next = expand_label(self.suite.hash, &self.write_secret, "traffic upd", &[], self.suite.hash.length());
        self.write_secret.zeroize();
        self.write = Keys::new(self.suite, &next);
        self.write_secret = next;
    }

    /// Takes one opened record: data goes to the reader, the rest is acted on.
    fn accept(&mut self, kind: u8, data: &[u8]) -> io::Result<()> {
        match kind {
            APPLICATION => {
                if self.taken == self.plain.len() {
                    self.plain.clear();
                    self.taken = 0;
                }
                self.plain.extend_from_slice(data);
            }
            ALERT => {
                if data.get(1) != Some(&0) {
                    return Err(alert_error(data));
                }
                self.closed = true;
            }
            HANDSHAKE => {
                self.late.extend_from_slice(data);
                while self.late.len() >= 4 {
                    let length = u32::from_be_bytes([0, self.late[1], self.late[2], self.late[3]]) as usize;
                    if length > MAX_MESSAGE {
                        return Err(bad("a TLS handshake message is too long"));
                    }
                    if self.late.len() < 4 + length {
                        break;
                    }
                    let message: Vec<u8> = self.late.drain(..4 + length).collect();
                    match (message[0], &message[4..]) {
                        // A ticket for resuming later (RFC 8446 section 4.6.1); in TLS 1.2, a request to
                        // renegotiate, which this client does not do.
                        (4, body) if !self.read.legacy => self.keep_ticket(body)?,
                        (0, []) if self.read.legacy => {}
                        // The server moves to its next key, and may ask this side to do the same.
                        (24, [asked @ (0 | 1)]) if !self.read.legacy => {
                            if !self.late.is_empty() {
                                return Err(bad("the TLS server sent more after its key update"));
                            }
                            let next = expand_label(
                                self.suite.hash,
                                &self.read_secret,
                                "traffic upd",
                                &[],
                                self.suite.hash.length(),
                            );
                            self.read_secret.zeroize();
                            self.read = Keys::new(self.suite, &next);
                            self.read_secret = next;
                            if *asked == 1 {
                                self.rekey_write();
                            }
                        }
                        _ => return Err(bad("an unexpected TLS handshake message arrived")),
                    }
                }
            }
            _ => return Err(bad("an unexpected TLS record arrived")),
        }
        Ok(())
    }

    /// Opens every whole record waiting in `incoming`.
    fn open_waiting(&mut self) -> io::Result<()> {
        let mut at = 0;
        while self.incoming.len() - at >= 5 && !self.closed {
            let header: [u8; 5] = self.incoming[at..at + 5].try_into().expect("5 bytes");
            let length = u16::from_be_bytes([header[3], header[4]]) as usize;
            if length > MAX_SEALED {
                return Err(bad("a TLS record is too long"));
            }
            if self.incoming.len() - at < 5 + length {
                break;
            }
            if header[0] != APPLICATION && !(self.read.legacy && matches!(header[0], ALERT | HANDSHAKE)) {
                return Err(bad("an unsealed TLS record arrived after the handshake"));
            }
            let mut body = self.incoming[at + 5..at + 5 + length].to_vec();
            let (kind, start, end) = self.read.open(&header, &mut body)?;
            self.accept(kind, &body[start..end])?;
            body.zeroize();
            at += 5 + length;
        }
        self.incoming.drain(..at);
        Ok(())
    }
}

impl<S: AsyncWrite + Unpin> Stream<S> {
    /// Writes what is waiting in `outgoing` to the connection.
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.outgoing.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.outgoing[self.sent..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(count)) => self.sent += count,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.outgoing.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Stream<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.taken < this.plain.len() {
                let count = buf.remaining().min(this.plain.len() - this.taken);
                buf.put_slice(&this.plain[this.taken..this.taken + count]);
                this.taken += count;
                return Poll::Ready(Ok(()));
            }
            if this.closed {
                return Poll::Ready(Ok(()));
            }
            let mut chunk = [0u8; 16 * 1024];
            let mut read = ReadBuf::new(&mut chunk);
            match Pin::new(&mut this.io).poll_read(cx, &mut read) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                // The connection ended without the closing alert: what was read so far may have been cut short.
                Poll::Ready(Ok(())) if read.filled().is_empty() => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the TLS connection was cut off",
                    )));
                }
                Poll::Ready(Ok(())) => this.incoming.extend_from_slice(read.filled()),
            }
            this.open_waiting()?;
            // An answer to the server's key update goes out on the next write or flush; try now as well.
            if !this.outgoing.is_empty() {
                let _ = this.drain(cx)?;
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Stream<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closing {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        // Nothing new is sealed while older records wait, so the buffer stays at a few records.
        if this.drain(cx)?.is_pending() {
            return Poll::Pending;
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write.sequence >= REKEY_AFTER && !this.write.legacy {
            this.rekey_write();
        }
        // Several records go out in one write, so a large answer is not one system call per 16 KB.
        let count = data.len().min(4 * FRAGMENT);
        for piece in data[..count].chunks(FRAGMENT) {
            this.write.seal(APPLICATION, piece, &mut this.outgoing);
        }
        let _ = this.drain(cx)?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.drain(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.closing {
            this.closing = true;
            // close_notify: the other side learns the data ended here on purpose.
            this.write.seal(ALERT, &[1, 0], &mut this.outgoing);
        }
        if this.drain(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}
