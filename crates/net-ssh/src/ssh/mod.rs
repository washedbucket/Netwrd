//! Cascade's own SSH client (RFC 4251-4254), so no SSH library or program is needed: key exchange with
//! curve25519-sha256 or ecdh-sha2-nistp256 (OpenSSH's strict key exchange against the Terrapin attack included),
//! ssh-ed25519, ecdsa-sha2-nistp256 and rsa-sha2-256/512 host keys, chacha20-poly1305@openssh.com and AES-GCM
//! packets, sign-in with none, password, keyboard-interactive, a key file or the SSH agent, session channels (exec,
//! shell, data, exit status) and remote port forwarding. The cryptography is in `extras`; this module is the
//! protocol.
//!
//! One task reads and decrypts packets; a driver task owns the writing side and every piece of state (channels and
//! their flow-control windows, pending requests, keepalives, re-keying), so the handles given out are cheap and
//! can be used from any task.

pub mod agent;
pub mod keys;
pub mod sftp;
mod wire;

pub use agent::Agent;
pub use keys::{PrivateKey, PublicKey};

use anyhow::{Context, Result, anyhow, bail, ensure};
use extras::aes::AesGcm;
use extras::chacha::OpenSsh;
use extras::sha2::{Digest, Sha256};
use extras::zeroize::Zeroize;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{mpsc, oneshot};
use wire::{Reader, Writer, choose};

const CLIENT_VERSION: &str = concat!("SSH-2.0-Cascade_", env!("CARGO_PKG_VERSION"));

const DISCONNECT: u8 = 1;
const IGNORE: u8 = 2;
const DEBUG: u8 = 4;
const SERVICE_REQUEST: u8 = 5;
const SERVICE_ACCEPT: u8 = 6;
const EXT_INFO: u8 = 7;
const KEXINIT: u8 = 20;
const NEWKEYS: u8 = 21;
const KEX_ECDH_INIT: u8 = 30;
const KEX_ECDH_REPLY: u8 = 31;
const USERAUTH_REQUEST: u8 = 50;
const USERAUTH_FAILURE: u8 = 51;
const USERAUTH_SUCCESS: u8 = 52;
const USERAUTH_BANNER: u8 = 53;
const USERAUTH_INFO_REQUEST: u8 = 60;
const USERAUTH_INFO_RESPONSE: u8 = 61;
const GLOBAL_REQUEST: u8 = 80;
const REQUEST_SUCCESS: u8 = 81;
const REQUEST_FAILURE: u8 = 82;
const CHANNEL_OPEN: u8 = 90;
const CHANNEL_OPEN_CONFIRMATION: u8 = 91;
const CHANNEL_OPEN_FAILURE: u8 = 92;
const CHANNEL_WINDOW_ADJUST: u8 = 93;
const CHANNEL_DATA: u8 = 94;
const CHANNEL_EXTENDED_DATA: u8 = 95;
const CHANNEL_EOF: u8 = 96;
const CHANNEL_CLOSE: u8 = 97;
const CHANNEL_REQUEST: u8 = 98;
const CHANNEL_SUCCESS: u8 = 99;
const CHANNEL_FAILURE: u8 = 100;

const MAX_PACKET: usize = 256 * 1024 + 1024;
/// Our receive window per channel, and the largest data packet we accept.
const WINDOW: u32 = 2 * 1024 * 1024;
const OUR_MAX_PACKET: u32 = 32 * 1024;
/// The client starts a new key exchange after this many bytes sent with one set of keys.
const REKEY_BYTES: u64 = 1 << 30;

const KEX: &[&str] = &["curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256"];
const HOST_KEYS: &[&str] = &["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256"];
const CIPHERS: &[&str] = &["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-gcm@openssh.com"];
/// AEAD ciphers carry their own integrity; MACs are listed because the field may not be empty, and are never used.
const MACS: &[&str] = &["hmac-sha2-256", "hmac-sha2-512"];

/// How the connection keeps itself alive.
#[derive(Clone, Debug)]
pub struct Options {
    /// Sends a keepalive request this often; `None` sends none.
    pub keepalive: Option<Duration>,
    /// Unanswered keepalives in a row before the connection counts as dead.
    pub keepalive_max: u32,
}

impl Default for Options {
    fn default() -> Self {
        Self { keepalive: Some(Duration::from_secs(15)), keepalive_max: 4 }
    }
}

/// ---------------------------------------------------------------------------------------------- packet protection
enum Seal {
    Plain,
    Chacha(Box<OpenSsh>),
    Gcm { key: Box<AesGcm>, iv: [u8; 12] },
}

enum Open {
    Plain,
    Chacha(Box<OpenSsh>),
    Gcm { key: Box<AesGcm>, iv: [u8; 12] },
}

fn next_nonce(iv: &mut [u8; 12]) -> [u8; 12] {
    let nonce = *iv;
    // RFC 5647: the last eight bytes count invocations.
    let counter = u64::from_be_bytes(iv[4..].try_into().unwrap()).wrapping_add(1);
    iv[4..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

impl Seal {
    fn seal(&mut self, sequence: u32, payload: &[u8]) -> Vec<u8> {
        let (block, aead) = match self {
            Seal::Plain => (8, false),
            Seal::Chacha(_) => (8, true),
            Seal::Gcm { .. } => (16, true),
        };
        // The length field counts toward the block alignment only when it is encrypted along with the rest.
        let covered = if aead { 1 + payload.len() } else { 5 + payload.len() };
        let mut padding = block - covered % block;
        if padding < 4 {
            padding += block;
        }
        let length = 1 + payload.len() + padding;
        let mut packet = Vec::with_capacity(4 + length + 16);
        packet.extend_from_slice(&(length as u32).to_be_bytes());
        packet.push(padding as u8);
        packet.extend_from_slice(payload);
        let mut pad = vec![0u8; padding];
        extras::random::fill(&mut pad).expect("the system random source failed");
        packet.extend_from_slice(&pad);
        match self {
            Seal::Plain => {}
            Seal::Chacha(key) => {
                let tag = key.seal_in_place(sequence, &mut packet);
                packet.extend_from_slice(&tag);
            }
            Seal::Gcm { key, iv } => {
                let (head, body) = packet.split_at_mut(4);
                let tag = key.seal_in_place(&next_nonce(iv), head, body);
                packet.extend_from_slice(&tag);
            }
        }
        packet
    }
}

async fn read_packet<R: AsyncRead + Unpin>(read: &mut R, open: &mut Open, sequence: u32) -> Result<Vec<u8>> {
    let mut head = [0u8; 4];
    read.read_exact(&mut head).await.context("the SSH server closed the connection")?;
    let plain = match open {
        Open::Plain => {
            let length = u32::from_be_bytes(head) as usize;
            ensure!((5..=MAX_PACKET).contains(&length), "the SSH server sent a packet of {length} bytes");
            let mut body = vec![0u8; length];
            read.read_exact(&mut body).await?;
            body
        }
        Open::Chacha(key) => {
            let length = u32::from_be_bytes(key.length(sequence, head)) as usize;
            ensure!(
                (5..=MAX_PACKET).contains(&length),
                "the SSH server sent a packet of {length} bytes (or the keys differ)"
            );
            let mut buffer = vec![0u8; 4 + length + 16];
            buffer[..4].copy_from_slice(&head);
            read.read_exact(&mut buffer[4..]).await?;
            let (packet, tag) = buffer.split_at_mut(4 + length);
            ensure!(key.open_in_place(sequence, packet, tag), "an SSH packet failed its integrity check");
            buffer.truncate(4 + length);
            buffer.drain(..4);
            buffer
        }
        Open::Gcm { key, iv } => {
            let length = u32::from_be_bytes(head) as usize;
            ensure!(
                (5..=MAX_PACKET).contains(&length) && length.is_multiple_of(16),
                "the SSH server sent a packet of {length} bytes"
            );
            let mut buffer = vec![0u8; length + 16];
            read.read_exact(&mut buffer).await?;
            let (body, tag) = buffer.split_at_mut(length);
            ensure!(key.open_in_place(&next_nonce(iv), &head, body, tag), "an SSH packet failed its integrity check");
            buffer.truncate(length);
            buffer
        }
    };
    let padding = plain[0] as usize;
    ensure!(padding >= 4 && padding < plain.len(), "an SSH packet has bad padding");
    let payload = plain[1..plain.len() - padding].to_vec();
    ensure!(!payload.is_empty(), "an SSH packet is empty");
    Ok(payload)
}

/// Reads and decrypts packets for the driver. After a NEWKEYS it waits for the driver to hand over the new keys.
async fn reader_task(
    mut read: BufReader<OwnedReadHalf>,
    packets: mpsc::Sender<Result<Vec<u8>>>,
    mut keys: mpsc::Receiver<(Open, bool)>,
) {
    let mut open = Open::Plain;
    let mut sequence = 0u32;
    loop {
        let result = read_packet(&mut read, &mut open, sequence).await;
        sequence = sequence.wrapping_add(1);
        match result {
            Ok(payload) if matches!(payload[0], IGNORE | DEBUG) => {}
            Ok(payload) => {
                let newkeys = payload[0] == NEWKEYS;
                if packets.send(Ok(payload)).await.is_err() {
                    return;
                }
                if newkeys {
                    let Some((next, strict)) = keys.recv().await else { return };
                    open = next;
                    if strict {
                        sequence = 0;
                    }
                }
            }
            Err(error) => {
                let _ = packets.send(Err(error)).await;
                return;
            }
        }
    }
}

fn derive(secret: &[u8], hash: &[u8], letter: u8, session: &[u8], length: usize) -> Vec<u8> {
    let mut out = Sha256::new()
        .chain_update(secret)
        .chain_update(hash)
        .chain_update([letter])
        .chain_update(session)
        .finalize()
        .to_vec();
    while out.len() < length {
        let more = Sha256::new().chain_update(secret).chain_update(hash).chain_update(&out).finalize();
        out.extend_from_slice(&more);
    }
    out.truncate(length);
    out
}

fn cipher_keys(
    cipher: &str,
    secret: &[u8],
    hash: &[u8],
    session: &[u8],
    iv_letter: u8,
    key_letter: u8,
) -> Result<(Seal, Open)> {
    // Builds the same key twice, once to seal and once to open; the caller keeps the side it needs.
    Ok(match cipher {
        "chacha20-poly1305@openssh.com" => {
            let key: [u8; 64] = derive(secret, hash, key_letter, session, 64).try_into().unwrap();
            let mut key: [u8; 64] = key;
            let pair = (Seal::Chacha(Box::new(OpenSsh::new(&key))), Open::Chacha(Box::new(OpenSsh::new(&key))));
            key.zeroize();
            pair
        }
        "aes256-gcm@openssh.com" | "aes128-gcm@openssh.com" => {
            let size = if cipher.starts_with("aes256") { 32 } else { 16 };
            let iv: [u8; 12] = derive(secret, hash, iv_letter, session, 12).try_into().unwrap();
            let mut key = derive(secret, hash, key_letter, session, size);
            let make = || {
                Box::new(if size == 32 {
                    AesGcm::new(key[..].try_into().expect("32 bytes"))
                } else {
                    AesGcm::new_128(key[..].try_into().expect("16 bytes"))
                })
            };
            let pair = (Seal::Gcm { key: make(), iv }, Open::Gcm { key: make(), iv });
            key.zeroize();
            pair
        }
        other => bail!("unsupported cipher {other}"),
    })
}

/// --------------------------------------------------------------------------------------------------- the driver
/// What a channel receives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelMsg {
    Data(Vec<u8>),
    /// Extended data; type 1 is the program's standard error.
    ExtendedData {
        ext: u32,
        data: Vec<u8>,
    },
    Eof,
    ExitStatus(u32),
    ExitSignal(String),
    Close,
}

enum Waiter {
    User(oneshot::Sender<Result<Vec<u8>>>),
    Keepalive,
}

enum Command {
    Raw(Vec<u8>),
    Open { kind: String, extra: Vec<u8>, reply: oneshot::Sender<Result<Channel>> },
    Global { payload: Vec<u8>, reply: oneshot::Sender<Result<Vec<u8>>> },
    Request { id: u32, kind: String, extra: Vec<u8>, reply: Option<oneshot::Sender<bool>> },
    Data { id: u32, ext: Option<u32>, data: Vec<u8>, done: oneshot::Sender<Result<()>> },
    Eof { id: u32 },
    Close { id: u32 },
    AcceptForwards,
    Disconnect { description: String },
}

struct ChannelState {
    remote: u32,
    remote_window: u64,
    remote_max: u32,
    consumed: u32,
    inbox: mpsc::UnboundedSender<ChannelMsg>,
    pending: VecDeque<(Option<u32>, Vec<u8>, Option<oneshot::Sender<Result<()>>>)>,
    requests: VecDeque<oneshot::Sender<bool>>,
    closed_by_us: bool,
}

#[derive(Default)]
struct Shared {
    closed: AtomicBool,
    server_sig_algs: Mutex<Vec<String>>,
    error: Mutex<Option<String>>,
    banner: Mutex<String>,
}

type HostCheck = Box<dyn FnOnce(&PublicKey) -> Result<()> + Send>;

struct Driver {
    write: OwnedWriteHalf,
    seal: Seal,
    send_sequence: u32,
    sent: u64,
    packets: mpsc::Receiver<Result<Vec<u8>>>,
    keys: mpsc::Sender<(Open, bool)>,
    commands: mpsc::UnboundedReceiver<Command>,
    commands_tx: mpsc::WeakUnboundedSender<Command>,
    client_version: String,
    server_version: String,
    session_id: Option<Vec<u8>>,
    host_key: Option<PublicKey>,
    check: Option<HostCheck>,
    strict: bool,
    kexing: bool,
    want_rekey: bool,
    deferred: Vec<Vec<u8>>,
    auth: mpsc::UnboundedSender<Vec<u8>>,
    forwarded: mpsc::UnboundedSender<Channel>,
    accept_forwards: bool,
    channels: HashMap<u32, ChannelState>,
    opening: HashMap<
        u32,
        (oneshot::Sender<Result<Channel>>, mpsc::UnboundedSender<ChannelMsg>, mpsc::UnboundedReceiver<ChannelMsg>),
    >,
    next_id: u32,
    globals: VecDeque<Waiter>,
    options: Options,
    unanswered: u32,
    shared: Arc<Shared>,
}

impl Driver {
    async fn send(&mut self, payload: Vec<u8>) -> Result<()> {
        // While keys are being exchanged only transport and key-exchange messages may go out (RFC 4253 7.1).
        if self.kexing && !(1..=49).contains(&payload[0]) {
            self.deferred.push(payload);
            return Ok(());
        }
        let packet = self.seal.seal(self.send_sequence, &payload);
        self.send_sequence = self.send_sequence.wrapping_add(1);
        self.sent += packet.len() as u64;
        self.write.write_all(&packet).await.context("the SSH connection could not be written")?;
        if self.sent > REKEY_BYTES && self.session_id.is_some() && !self.kexing {
            self.want_rekey = true;
        }
        Ok(())
    }

    async fn next_packet(&mut self) -> Result<Vec<u8>> {
        match self.packets.recv().await {
            Some(result) => result,
            None => bail!("the SSH connection is closed"),
        }
    }

    /// The next key-exchange packet; anything else that arrives meanwhile is handled as usual (on a re-key) or is
    /// a protocol error (on the first exchange, which strict key exchange keeps clean).
    async fn next_kex_packet(&mut self, first: bool) -> Result<Vec<u8>> {
        loop {
            let packet = self.next_packet().await?;
            match packet[0] {
                DISCONNECT => return Err(disconnect_error(&packet)),
                KEXINIT..=49 => return Ok(packet),
                _ if first => bail!("the SSH server sent message {} during the first key exchange", packet[0]),
                _ => Box::pin(self.handle(packet)).await?,
            }
        }
    }

    async fn kex(&mut self, server_init: Option<Vec<u8>>) -> Result<()> {
        let first = self.session_id.is_none();
        self.kexing = true;
        let mut cookie = [0u8; 16];
        extras::random::fill(&mut cookie).map_err(|_| anyhow!("no randomness"))?;
        let mut kex_names: Vec<&str> = KEX.to_vec();
        if first {
            kex_names.extend(["ext-info-c", "kex-strict-c-v00@openssh.com"]);
        }
        let mut init = Writer::message(KEXINIT);
        init.raw(&cookie)
            .names(&kex_names)
            .names(HOST_KEYS)
            .names(CIPHERS)
            .names(CIPHERS)
            .names(MACS)
            .names(MACS)
            .names(&["none"])
            .names(&["none"])
            .names(&[])
            .names(&[])
            .boolean(false)
            .u32(0);
        let client_init = init.finish();
        self.send(client_init.clone()).await?;
        let server_init = match server_init {
            Some(packet) => packet,
            None => loop {
                let packet = self.next_kex_packet(first).await?;
                if packet[0] == KEXINIT {
                    break packet;
                }
            },
        };
        let mut r = Reader::new(&server_init[17..]);
        let server_kex = r.names()?;
        let server_host_keys = r.names()?;
        let ciphers_up = r.names()?;
        let ciphers_down = r.names()?;
        let kex = choose(KEX, &server_kex, "key exchange method")?;
        let host_algorithm = choose(HOST_KEYS, &server_host_keys, "host key type")?;
        let cipher_up = choose(CIPHERS, &ciphers_up, "cipher")?;
        let cipher_down = choose(CIPHERS, &ciphers_down, "cipher")?;
        if first && server_kex.iter().any(|name| name == "kex-strict-s-v00@openssh.com") {
            self.strict = true;
        }
        let curve25519 = kex.starts_with("curve25519");
        let mut private = [0u8; 32];
        let client_public = if curve25519 {
            extras::random::fill(&mut private).map_err(|_| anyhow!("no randomness"))?;
            extras::x25519::public_key(&private).to_vec()
        } else {
            let (secret, public) = extras::p256::generate().map_err(|_| anyhow!("no randomness"))?;
            private = secret;
            public.to_vec()
        };
        let mut message = Writer::message(KEX_ECDH_INIT);
        message.string(&client_public);
        self.send(message.finish()).await?;
        let reply = self.next_kex_packet(first).await?;
        if reply[0] != KEX_ECDH_REPLY {
            bail!("the SSH server sent message {} instead of its key exchange reply", reply[0]);
        }
        let mut r = Reader::new(&reply[1..]);
        let host_blob = r.string()?.to_vec();
        let server_public = r.string()?.to_vec();
        let signature = r.string()?.to_vec();
        let shared = if curve25519 {
            <[u8; 32]>::try_from(&server_public[..])
                .ok()
                .and_then(|theirs| extras::x25519::multiply_point(&private, &theirs))
        } else {
            extras::p256::agree(&private, &server_public)
        };
        private.zeroize();
        let mut shared = shared.context("the server's key exchange value is invalid")?;
        let mut secret = Writer::new();
        secret.mpint(&shared);
        shared.zeroize();
        let secret = secret.finish();
        let mut exchange = Writer::new();
        exchange
            .text(&self.client_version)
            .text(&self.server_version)
            .string(&client_init)
            .string(&server_init)
            .string(&host_blob)
            .string(&client_public)
            .string(&server_public)
            .raw(&secret);
        let hash = Sha256::digest(exchange.finish()).to_vec();
        let host_key = PublicKey::from_blob(&host_blob)?;
        let expected_kind = if host_algorithm.starts_with("rsa-sha2") { "ssh-rsa" } else { host_algorithm.as_str() };
        ensure!(
            host_key.algorithm == expected_kind,
            "the server's host key is {} although {host_algorithm} was agreed",
            host_key.algorithm
        );
        ensure!(
            Reader::new(&signature).text()? == host_algorithm,
            "the server signed with another algorithm than the agreed {host_algorithm}"
        );
        host_key.verify(&hash, &signature).context("the server could not prove it holds its host key")?;
        match &self.host_key {
            None => {
                if let Some(check) = self.check.take() {
                    check(&host_key)?;
                }
                self.host_key = Some(host_key);
            }
            Some(known) => ensure!(*known == host_key, "the server's host key changed during a re-key"),
        }
        let session = self.session_id.get_or_insert_with(|| hash.clone()).clone();
        self.send(vec![NEWKEYS]).await?;
        self.seal = cipher_keys(&cipher_up, &secret, &hash, &session, b'A', b'C')?.0;
        if self.strict {
            self.send_sequence = 0;
        }
        self.sent = 0;
        let newkeys = self.next_kex_packet(first).await?;
        ensure!(newkeys[0] == NEWKEYS, "the SSH server sent message {} instead of NEWKEYS", newkeys[0]);
        let open = cipher_keys(&cipher_down, &secret, &hash, &session, b'B', b'D')?.1;
        self.keys.send((open, self.strict)).await.map_err(|_| anyhow!("the SSH reader stopped"))?;
        self.kexing = false;
        self.want_rekey = false;
        for payload in std::mem::take(&mut self.deferred) {
            self.send(payload).await?;
        }
        Ok(())
    }

    fn new_channel(
        &mut self,
        remote: u32,
        remote_window: u32,
        remote_max: u32,
        inbox: mpsc::UnboundedSender<ChannelMsg>,
    ) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.channels.insert(
            id,
            ChannelState {
                remote,
                remote_window: remote_window as u64,
                remote_max: remote_max.max(1),
                consumed: 0,
                inbox,
                pending: VecDeque::new(),
                requests: VecDeque::new(),
                closed_by_us: false,
            },
        );
        id
    }

    fn handle_for(&self, id: u32, inbox: mpsc::UnboundedReceiver<ChannelMsg>) -> Option<Channel> {
        Some(Channel { id, commands: self.commands_tx.upgrade()?, inbox })
    }

    /// Sends what the window allows of a channel's queued data.
    async fn flush(&mut self, id: u32) -> Result<()> {
        let mut out = Vec::new();
        if let Some(state) = self.channels.get_mut(&id) {
            while let Some((ext, data, _)) = state.pending.front_mut() {
                if state.remote_window == 0 {
                    break;
                }
                let take = data
                    .len()
                    .min(state.remote_window as usize)
                    .min(state.remote_max as usize)
                    .min(OUR_MAX_PACKET as usize * 2);
                let piece: Vec<u8> = data.drain(..take).collect();
                let mut message = Writer::message(if ext.is_some() { CHANNEL_EXTENDED_DATA } else { CHANNEL_DATA });
                message.u32(state.remote);
                if let Some(ext) = ext {
                    message.u32(*ext);
                }
                message.string(&piece);
                out.push(message.finish());
                state.remote_window -= take as u64;
                if data.is_empty()
                    && let Some((_, _, Some(done))) = state.pending.pop_front()
                {
                    let _ = done.send(Ok(()));
                }
            }
        }
        for payload in out {
            self.send(payload).await?;
        }
        Ok(())
    }

    async fn handle(&mut self, packet: Vec<u8>) -> Result<()> {
        let mut r = Reader::new(&packet[1..]);
        match packet[0] {
            DISCONNECT => return Err(disconnect_error(&packet)),
            KEXINIT => self.kex(Some(packet)).await?,
            EXT_INFO => {
                for _ in 0..r.u32()?.min(64) {
                    let name = r.text()?;
                    let value = r.text()?;
                    if name == "server-sig-algs" {
                        *self.shared.server_sig_algs.lock().unwrap_or_else(|e| e.into_inner()) =
                            value.split(',').map(str::to_string).collect();
                    }
                }
            }
            SERVICE_ACCEPT | USERAUTH_REQUEST..=79 => {
                let _ = self.auth.send(packet);
            }
            GLOBAL_REQUEST => {
                let _name = r.text()?;
                if r.boolean()? {
                    self.send(vec![REQUEST_FAILURE]).await?;
                }
            }
            REQUEST_SUCCESS | REQUEST_FAILURE => match self.globals.pop_front() {
                Some(Waiter::Keepalive) => self.unanswered = 0,
                Some(Waiter::User(reply)) => {
                    self.unanswered = 0;
                    let _ = reply.send(if packet[0] == REQUEST_SUCCESS {
                        Ok(r.rest().to_vec())
                    } else {
                        Err(anyhow!("the server refused the request"))
                    });
                }
                None => {}
            },
            CHANNEL_OPEN_CONFIRMATION => {
                let (local, remote, window, max) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
                if let Some((reply, inbox_tx, inbox)) = self.opening.remove(&local) {
                    self.channels.insert(
                        local,
                        ChannelState {
                            remote,
                            remote_window: window as u64,
                            remote_max: max.max(1),
                            consumed: 0,
                            inbox: inbox_tx,
                            pending: VecDeque::new(),
                            requests: VecDeque::new(),
                            closed_by_us: false,
                        },
                    );
                    match self.handle_for(local, inbox) {
                        Some(channel) => {
                            let _ = reply.send(Ok(channel));
                        }
                        None => self.channels.remove(&local).map(drop).unwrap_or(()),
                    }
                }
            }
            CHANNEL_OPEN_FAILURE => {
                let (local, code) = (r.u32()?, r.u32()?);
                let description = r.text().unwrap_or_default();
                if let Some((reply, _, _)) = self.opening.remove(&local) {
                    let _ = reply.send(Err(anyhow!("the server refused the channel ({code}): {description}")));
                }
            }
            CHANNEL_WINDOW_ADJUST => {
                let (local, more) = (r.u32()?, r.u32()?);
                if let Some(state) = self.channels.get_mut(&local) {
                    state.remote_window = (state.remote_window + more as u64).min(u32::MAX as u64);
                }
                self.flush(local).await?;
            }
            CHANNEL_DATA | CHANNEL_EXTENDED_DATA => {
                let local = r.u32()?;
                let ext = if packet[0] == CHANNEL_EXTENDED_DATA { Some(r.u32()?) } else { None };
                let data = r.string()?.to_vec();
                let mut adjust = None;
                if let Some(state) = self.channels.get_mut(&local) {
                    state.consumed += data.len() as u32;
                    let _ = state.inbox.send(match ext {
                        Some(ext) => ChannelMsg::ExtendedData { ext, data },
                        None => ChannelMsg::Data(data),
                    });
                    if state.consumed >= WINDOW / 2 {
                        adjust = Some((state.remote, state.consumed));
                        state.consumed = 0;
                    }
                }
                if let Some((remote, amount)) = adjust {
                    let mut message = Writer::message(CHANNEL_WINDOW_ADJUST);
                    message.u32(remote).u32(amount);
                    self.send(message.finish()).await?;
                }
            }
            CHANNEL_EOF => {
                if let Some(state) = self.channels.get(&r.u32()?) {
                    let _ = state.inbox.send(ChannelMsg::Eof);
                }
            }
            CHANNEL_CLOSE => {
                let local = r.u32()?;
                if let Some(mut state) = self.channels.remove(&local) {
                    let _ = state.inbox.send(ChannelMsg::Close);
                    for (_, _, done) in state.pending.drain(..) {
                        if let Some(done) = done {
                            let _ = done.send(Err(anyhow!("the channel closed")));
                        }
                    }
                    if !state.closed_by_us {
                        let mut message = Writer::message(CHANNEL_CLOSE);
                        message.u32(state.remote);
                        self.send(message.finish()).await?;
                    }
                }
            }
            CHANNEL_REQUEST => {
                let local = r.u32()?;
                let kind = r.text()?;
                let want_reply = r.boolean()?;
                let message = match kind.as_str() {
                    "exit-status" => Some(ChannelMsg::ExitStatus(r.u32()?)),
                    "exit-signal" => Some(ChannelMsg::ExitSignal(r.text()?)),
                    _ => None,
                };
                let remote = self.channels.get(&local).map(|state| state.remote);
                if let (Some(message), Some(state)) = (message, self.channels.get(&local)) {
                    let _ = state.inbox.send(message);
                }
                if want_reply && let Some(remote) = remote {
                    let mut reply = Writer::message(CHANNEL_FAILURE);
                    reply.u32(remote);
                    self.send(reply.finish()).await?;
                }
            }
            CHANNEL_SUCCESS | CHANNEL_FAILURE => {
                if let Some(state) = self.channels.get_mut(&r.u32()?)
                    && let Some(reply) = state.requests.pop_front()
                {
                    let _ = reply.send(packet[0] == CHANNEL_SUCCESS);
                }
            }
            CHANNEL_OPEN => {
                let kind = r.text()?;
                let (remote, window, max) = (r.u32()?, r.u32()?, r.u32()?);
                if kind == "forwarded-tcpip" && self.accept_forwards {
                    let (inbox_tx, inbox) = mpsc::unbounded_channel();
                    let local = self.new_channel(remote, window, max, inbox_tx);
                    let mut confirm = Writer::message(CHANNEL_OPEN_CONFIRMATION);
                    confirm.u32(remote).u32(local).u32(WINDOW).u32(OUR_MAX_PACKET);
                    self.send(confirm.finish()).await?;
                    if let Some(channel) = self.handle_for(local, inbox) {
                        let _ = self.forwarded.send(channel);
                    }
                } else {
                    let mut refuse = Writer::message(CHANNEL_OPEN_FAILURE);
                    refuse.u32(remote).u32(1).text("Cascade does not accept this channel").text("");
                    self.send(refuse.finish()).await?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Returns false when the connection should end.
    async fn command(&mut self, command: Command) -> Result<bool> {
        match command {
            Command::Raw(payload) => self.send(payload).await?,
            Command::Open { kind, extra, reply } => {
                let id = self.next_id;
                self.next_id = self.next_id.wrapping_add(1);
                let (inbox_tx, inbox) = mpsc::unbounded_channel();
                self.opening.insert(id, (reply, inbox_tx, inbox));
                let mut message = Writer::message(CHANNEL_OPEN);
                message.text(&kind).u32(id).u32(WINDOW).u32(OUR_MAX_PACKET).raw(&extra);
                self.send(message.finish()).await?;
            }
            Command::Global { payload, reply } => {
                self.globals.push_back(Waiter::User(reply));
                self.send(payload).await?;
            }
            Command::Request { id, kind, extra, reply } => {
                let Some(state) = self.channels.get_mut(&id) else {
                    if let Some(reply) = reply {
                        let _ = reply.send(false);
                    }
                    return Ok(true);
                };
                let remote = state.remote;
                let want_reply = reply.is_some();
                if let Some(reply) = reply {
                    state.requests.push_back(reply);
                }
                let mut message = Writer::message(CHANNEL_REQUEST);
                message.u32(remote).text(&kind).boolean(want_reply).raw(&extra);
                self.send(message.finish()).await?;
            }
            Command::Data { id, ext, data, done } => match self.channels.get_mut(&id) {
                Some(state) if !state.closed_by_us => {
                    if data.is_empty() {
                        let _ = done.send(Ok(()));
                    } else {
                        state.pending.push_back((ext, data, Some(done)));
                        self.flush(id).await?;
                    }
                }
                _ => {
                    let _ = done.send(Err(anyhow!("the channel is closed")));
                }
            },
            Command::Eof { id } => {
                if let Some(state) = self.channels.get(&id) {
                    let mut message = Writer::message(CHANNEL_EOF);
                    message.u32(state.remote);
                    self.send(message.finish()).await?;
                }
            }
            Command::Close { id } => {
                if let Some(state) = self.channels.get_mut(&id)
                    && !state.closed_by_us
                {
                    state.closed_by_us = true;
                    let mut message = Writer::message(CHANNEL_CLOSE);
                    message.u32(state.remote);
                    self.send(message.finish()).await?;
                }
            }
            Command::AcceptForwards => self.accept_forwards = true,
            Command::Disconnect { description } => {
                let mut message = Writer::message(DISCONNECT);
                message.u32(11).text(&description).text("");
                let _ = self.send(message.finish()).await;
                let _ = self.write.shutdown().await;
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn keepalive(&mut self) -> Result<()> {
        ensure!(self.unanswered < self.options.keepalive_max.max(1), "the SSH server stopped answering keepalives");
        self.unanswered += 1;
        self.globals.push_back(Waiter::Keepalive);
        let mut message = Writer::message(GLOBAL_REQUEST);
        message.text("keepalive@openssh.com").boolean(true);
        self.send(message.finish()).await
    }

    async fn run(mut self, ready: oneshot::Sender<Result<(Vec<u8>, PublicKey)>>) {
        match self.kex(None).await {
            Ok(()) => {
                let _ = ready.send(Ok((
                    self.session_id.clone().unwrap_or_default(),
                    self.host_key.clone().expect("set by the key exchange"),
                )));
            }
            Err(error) => {
                let _ = ready.send(Err(error));
                self.shared.closed.store(true, Ordering::SeqCst);
                return;
            }
        }
        let period = self.options.keepalive.unwrap_or(Duration::from_secs(3600 * 24));
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        let outcome: Result<()> = async {
            loop {
                if self.want_rekey {
                    self.kex(None).await?;
                }
                tokio::select! {
                    packet = self.packets.recv() => match packet {
                        Some(Ok(packet)) => self.handle(packet).await?,
                        Some(Err(error)) => return Err(error),
                        None => bail!("the SSH connection is closed"),
                    },
                    command = self.commands.recv() => match command {
                        Some(command) => if !self.command(command).await? { return Ok(()) },
                        None => {
                            // Every handle is gone: say goodbye.
                            self.command(Command::Disconnect { description: "done".into() }).await?;
                            return Ok(());
                        }
                    },
                    _ = ticker.tick(), if self.options.keepalive.is_some() => self.keepalive().await?,
                }
            }
        }
        .await;
        if let Err(error) = outcome {
            *self.shared.error.lock().unwrap_or_else(|e| e.into_inner()) = Some(format!("{error:#}"));
        }
        self.shared.closed.store(true, Ordering::SeqCst);
        for (_, mut state) in self.channels.drain() {
            let _ = state.inbox.send(ChannelMsg::Close);
            for (_, _, done) in state.pending.drain(..) {
                if let Some(done) = done {
                    let _ = done.send(Err(anyhow!("the SSH connection closed")));
                }
            }
        }
    }
}

fn disconnect_error(packet: &[u8]) -> anyhow::Error {
    let mut r = Reader::new(&packet[1..]);
    let code = r.u32().unwrap_or(0);
    let text = r.text().unwrap_or_default();
    anyhow!("the SSH server disconnected ({code}): {text}")
}

async fn read_version(read: &mut BufReader<OwnedReadHalf>) -> Result<String> {
    // Servers may send other lines before their version line (RFC 4253 4.2).
    for _ in 0..64 {
        let mut line = Vec::new();
        let count = (&mut *read).take(256).read_until(b'\n', &mut line).await?;
        ensure!(count > 0, "the server closed the connection before saying it speaks SSH");
        let text = String::from_utf8_lossy(&line).trim_end_matches(['\r', '\n']).to_string();
        if text.starts_with("SSH-") {
            ensure!(
                text.starts_with("SSH-2.0-") || text.starts_with("SSH-1.99-"),
                "the server speaks {text}, not SSH 2"
            );
            return Ok(text);
        }
    }
    bail!("the server did not say it speaks SSH")
}

/// ---------------------------------------------------------------------------------------------- the public side
/// An SSH connection after key exchange: sign in, then open channels.
pub struct Client {
    commands: mpsc::UnboundedSender<Command>,
    auth: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    forwarded: tokio::sync::Mutex<mpsc::UnboundedReceiver<Channel>>,
    service: AtomicBool,
    shared: Arc<Shared>,
    session_id: Vec<u8>,
    host_key: PublicKey,
}

/// One prompt of keyboard-interactive sign-in.
#[derive(Debug, Clone)]
pub struct Prompt {
    pub text: String,
    pub echo: bool,
}

/// Exchanges versions and keys over `stream`. `check` sees the server's host key (whose signature has already
/// been verified) and refuses it by returning an error; nothing else is sent before it agrees.
pub async fn connect(
    stream: TcpStream,
    options: Options,
    check: impl FnOnce(&PublicKey) -> Result<()> + Send + 'static,
) -> Result<Client> {
    let _ = stream.set_nodelay(true);
    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read);
    write.write_all(format!("{CLIENT_VERSION}\r\n").as_bytes()).await?;
    let server_version = read_version(&mut read).await?;
    let (packets_tx, packets) = mpsc::channel(64);
    let (keys, keys_rx) = mpsc::channel(1);
    tokio::spawn(reader_task(read, packets_tx, keys_rx));
    let (commands_tx, commands) = mpsc::unbounded_channel();
    let (auth_tx, auth) = mpsc::unbounded_channel();
    let (forwarded_tx, forwarded) = mpsc::unbounded_channel();
    let shared = Arc::new(Shared::default());
    let driver = Driver {
        write,
        seal: Seal::Plain,
        send_sequence: 0,
        sent: 0,
        packets,
        keys,
        commands,
        commands_tx: commands_tx.downgrade(),
        client_version: CLIENT_VERSION.into(),
        server_version,
        session_id: None,
        host_key: None,
        check: Some(Box::new(check)),
        strict: false,
        kexing: false,
        want_rekey: false,
        deferred: Vec::new(),
        auth: auth_tx,
        forwarded: forwarded_tx,
        accept_forwards: false,
        channels: HashMap::new(),
        opening: HashMap::new(),
        next_id: 0,
        globals: VecDeque::new(),
        options,
        unanswered: 0,
        shared: shared.clone(),
    };
    let (ready_tx, ready) = oneshot::channel();
    tokio::spawn(driver.run(ready_tx));
    let (session_id, host_key) = ready.await.context("the SSH connection ended during the key exchange")??;
    Ok(Client {
        commands: commands_tx,
        auth: tokio::sync::Mutex::new(auth),
        forwarded: tokio::sync::Mutex::new(forwarded),
        service: AtomicBool::new(false),
        shared,
        session_id,
        host_key,
    })
}

enum AuthReply {
    Success,
    Failure,
    Info(Vec<u8>),
}

impl Client {
    pub fn host_key(&self) -> &PublicKey {
        &self.host_key
    }

    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::SeqCst)
    }

    /// Why the connection ended, when it did with an error.
    pub fn error(&self) -> Option<String> {
        self.shared.error.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The server's sign-in banner, if it sent one.
    pub fn banner(&self) -> String {
        self.shared.banner.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn command(&self, command: Command) -> Result<()> {
        self.commands.send(command).map_err(|_| {
            anyhow!("the SSH connection is closed{}", self.error().map(|e| format!(": {e}")).unwrap_or_default())
        })
    }

    async fn auth_message(&self) -> Result<Vec<u8>> {
        let mut auth = self.auth.lock().await;
        loop {
            let message = auth.recv().await.ok_or_else(|| {
                anyhow!(
                    "the SSH connection closed while signing in{}",
                    self.error().map(|e| format!(": {e}")).unwrap_or_default()
                )
            })?;
            if message[0] == USERAUTH_BANNER {
                let text = Reader::new(&message[1..]).text().unwrap_or_default();
                self.shared.banner.lock().unwrap_or_else(|e| e.into_inner()).push_str(&text);
                continue;
            }
            return Ok(message);
        }
    }

    async fn userauth(&self, payload: Vec<u8>) -> Result<AuthReply> {
        if !self.service.load(Ordering::SeqCst) {
            let mut request = Writer::message(SERVICE_REQUEST);
            request.text("ssh-userauth");
            self.command(Command::Raw(request.finish()))?;
            let reply = self.auth_message().await?;
            ensure!(reply[0] == SERVICE_ACCEPT, "the server did not offer sign-in");
            self.service.store(true, Ordering::SeqCst);
        }
        self.command(Command::Raw(payload))?;
        let reply = self.auth_message().await?;
        Ok(match reply[0] {
            USERAUTH_SUCCESS => AuthReply::Success,
            USERAUTH_FAILURE => AuthReply::Failure,
            _ => AuthReply::Info(reply),
        })
    }

    fn request(user: &str, method: &str) -> Writer {
        let mut request = Writer::message(USERAUTH_REQUEST);
        request.text(user).text("ssh-connection").text(method);
        request
    }

    pub async fn auth_none(&self, user: &str) -> Result<bool> {
        Ok(matches!(self.userauth(Self::request(user, "none").finish()).await?, AuthReply::Success))
    }

    pub async fn auth_password(&self, user: &str, password: &str) -> Result<bool> {
        let mut request = Self::request(user, "password");
        request.boolean(false).text(password);
        Ok(matches!(self.userauth(request.finish()).await?, AuthReply::Success))
    }

    /// Keyboard-interactive sign-in; `respond` answers each round of prompts.
    pub async fn auth_keyboard_interactive(
        &self,
        user: &str,
        mut respond: impl FnMut(&[Prompt]) -> Vec<String>,
    ) -> Result<bool> {
        let mut request = Self::request(user, "keyboard-interactive");
        request.text("").text("");
        let mut reply = self.userauth(request.finish()).await?;
        for _ in 0..8 {
            match reply {
                AuthReply::Success => return Ok(true),
                AuthReply::Failure => return Ok(false),
                AuthReply::Info(message) => {
                    ensure!(message[0] == USERAUTH_INFO_REQUEST, "unexpected sign-in message {}", message[0]);
                    let mut r = Reader::new(&message[1..]);
                    let (_name, _instruction, _language) = (r.text()?, r.text()?, r.text()?);
                    let count = r.u32()?.min(64);
                    let mut prompts = Vec::new();
                    for _ in 0..count {
                        prompts.push(Prompt { text: r.text()?, echo: r.boolean()? });
                    }
                    let answers = respond(&prompts);
                    let mut response = Writer::message(USERAUTH_INFO_RESPONSE);
                    response.u32(prompts.len() as u32);
                    for index in 0..prompts.len() {
                        response.text(answers.get(index).map(String::as_str).unwrap_or(""));
                    }
                    self.command(Command::Raw(response.finish()))?;
                    let next = self.auth_message().await?;
                    reply = match next[0] {
                        USERAUTH_SUCCESS => AuthReply::Success,
                        USERAUTH_FAILURE => AuthReply::Failure,
                        _ => AuthReply::Info(next),
                    };
                }
            }
        }
        Ok(false)
    }

    /// Whether RSA keys should sign with SHA-512 (the server listed it) rather than SHA-256.
    fn rsa_sha512(&self) -> bool {
        self.shared.server_sig_algs.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|a| a == "rsa-sha2-512")
    }

    fn signed_data(&self, user: &str, algorithm: &str, blob: &[u8]) -> (Vec<u8>, Writer) {
        let mut request = Self::request(user, "publickey");
        request.boolean(true).text(algorithm).string(blob);
        let body = request.finish();
        let mut data = Writer::new();
        data.string(&self.session_id).raw(&body);
        let mut request = Writer::new();
        request.raw(&body);
        (data.finish(), request)
    }

    pub async fn auth_publickey(&self, user: &str, key: &PrivateKey) -> Result<bool> {
        let sha512 = self.rsa_sha512();
        let (data, mut request) = self.signed_data(user, key.signing_algorithm(sha512), &key.public.blob);
        request.string(&key.sign(&data, sha512)?);
        Ok(matches!(self.userauth(request.finish()).await?, AuthReply::Success))
    }

    /// Tries each of the agent's keys; the private keys stay in the agent.
    pub async fn auth_agent(&self, user: &str, agent: &mut Agent) -> Result<bool> {
        let sha512 = self.rsa_sha512();
        for identity in agent.identities().await? {
            let algorithm = match identity.key.algorithm.as_str() {
                "ssh-rsa" if sha512 => "rsa-sha2-512",
                "ssh-rsa" => "rsa-sha2-256",
                other => other,
            }
            .to_string();
            let (data, mut request) = self.signed_data(user, &algorithm, &identity.key.blob);
            let Ok(signature) = agent.sign(&identity.key, &data, sha512).await else { continue };
            request.string(&signature);
            if matches!(self.userauth(request.finish()).await?, AuthReply::Success) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn open(&self, kind: &str, extra: Vec<u8>) -> Result<Channel> {
        let (reply, answer) = oneshot::channel();
        self.command(Command::Open { kind: kind.into(), extra, reply })?;
        answer.await.map_err(|_| anyhow!("the SSH connection closed before the channel opened"))?
    }

    pub async fn open_session(&self) -> Result<Channel> {
        self.open("session", Vec::new()).await
    }

    /// Asks the server to listen on `address:port` and send each connection back as a channel (read them with
    /// [`Client::accept_forwarded`]). Returns the port, which the server picks when `port` is 0.
    pub async fn tcpip_forward(&self, address: &str, port: u32) -> Result<u32> {
        self.command(Command::AcceptForwards)?;
        let mut request = Writer::message(GLOBAL_REQUEST);
        request.text("tcpip-forward").boolean(true).text(address).u32(port);
        let (reply, answer) = oneshot::channel();
        self.command(Command::Global { payload: request.finish(), reply })?;
        let rest = answer.await.map_err(|_| anyhow!("the SSH connection closed"))??;
        Ok(if port == 0 && rest.len() >= 4 { u32::from_be_bytes(rest[..4].try_into().unwrap()) } else { port })
    }

    /// The next connection the server forwards; `None` when the connection has ended.
    pub async fn accept_forwarded(&self) -> Option<Channel> {
        self.forwarded.lock().await.recv().await
    }

    pub async fn disconnect(&self, description: &str) {
        let _ = self.command(Command::Disconnect { description: description.into() });
    }
}

/// A channel: a program's session, or one forwarded connection.
pub struct Channel {
    id: u32,
    commands: mpsc::UnboundedSender<Command>,
    inbox: mpsc::UnboundedReceiver<ChannelMsg>,
}

impl Channel {
    async fn request(&self, kind: &str, extra: Vec<u8>) -> Result<()> {
        let (reply, answer) = oneshot::channel();
        self.commands
            .send(Command::Request { id: self.id, kind: kind.into(), extra, reply: Some(reply) })
            .map_err(|_| anyhow!("the SSH connection is closed"))?;
        ensure!(answer.await.unwrap_or(false), "the server refused the {kind} request");
        Ok(())
    }

    /// Runs `command` through the user's shell on the server.
    pub async fn exec(&self, command: &[u8]) -> Result<()> {
        let mut extra = Writer::new();
        extra.string(command);
        self.request("exec", extra.finish()).await
    }

    /// Starts a named service of the server, such as `sftp`.
    pub async fn subsystem(&self, name: &str) -> Result<()> {
        let mut extra = Writer::new();
        extra.string(name.as_bytes());
        self.request("subsystem", extra.finish()).await
    }

    pub async fn shell(&self) -> Result<()> {
        self.request("shell", Vec::new()).await
    }

    async fn send(&self, ext: Option<u32>, data: &[u8]) -> Result<()> {
        let (done, finished) = oneshot::channel();
        self.commands
            .send(Command::Data { id: self.id, ext, data: data.to_vec(), done })
            .map_err(|_| anyhow!("the SSH connection is closed"))?;
        finished.await.map_err(|_| anyhow!("the SSH connection closed"))?
    }

    /// Sends data, waiting while the server's window is full.
    pub async fn data(&self, data: &[u8]) -> Result<()> {
        self.send(None, data).await
    }

    pub async fn eof(&self) -> Result<()> {
        self.commands.send(Command::Eof { id: self.id }).map_err(|_| anyhow!("the SSH connection is closed"))
    }

    pub async fn close(&self) -> Result<()> {
        self.commands.send(Command::Close { id: self.id }).map_err(|_| anyhow!("the SSH connection is closed"))
    }

    /// The next message; `None` once the channel is gone.
    pub async fn wait(&mut self) -> Option<ChannelMsg> {
        match self.inbox.recv().await {
            Some(ChannelMsg::Close) | None => None,
            other => other,
        }
    }

    /// The channel as a byte stream (standard error is dropped), for joining it to a socket.
    pub fn into_stream(mut self) -> tokio::io::DuplexStream {
        let (outside, inside) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let (mut from_user, mut to_user) = tokio::io::split(inside);
            let mut buffer = vec![0u8; 32 * 1024];
            let (mut reading, mut writing) = (true, true);
            while reading || writing {
                tokio::select! {
                    read = from_user.read(&mut buffer), if reading => match read {
                        Ok(0) | Err(_) => {
                            reading = false;
                            let _ = self.eof().await;
                        }
                        Ok(count) => if self.data(&buffer[..count]).await.is_err() { break },
                    },
                    message = self.inbox.recv(), if writing => match message {
                        Some(ChannelMsg::Data(data)) => if to_user.write_all(&data).await.is_err() { writing = false },
                        Some(ChannelMsg::Eof) => { writing = false; let _ = to_user.shutdown().await; }
                        Some(ChannelMsg::Close) | None => break,
                        Some(_) => {}
                    },
                }
            }
            let _ = to_user.shutdown().await;
            let _ = self.close().await;
        });
        outside
    }
}
