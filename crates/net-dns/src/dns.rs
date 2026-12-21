//! Cascade's own DNS resolver: DNS over HTTPS, TLS or plain UDP to the chosen providers, with a small cache that serves
//! an expired answer while it refreshes, one lookup per host at a time, and answers that point at private addresses
//! refused for public names (DNS rebinding).

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const MAX_MESSAGE_BYTES: usize = 4096;
pub const CACHE_ENTRIES: usize = 512;
const MIN_TTL: u64 = 20;
const MAX_TTL: u64 = 900;
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    System,
    Udp,
    Https,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolver {
    pub transport: Transport,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub servers: Vec<IpAddr>,
    #[serde(default)]
    pub interface: String,
}

impl Default for Resolver {
    fn default() -> Self {
        Self { transport: Transport::System, provider: "system".into(), servers: Vec::new(), interface: "auto".into() }
    }
}

pub struct Provider {
    pub id: &'static str,
    pub label: &'static str,
    pub servers: &'static [IpAddr],
    pub https: Option<&'static str>,
}

const CLOUDFLARE: [IpAddr; 2] = [IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1))];
const GOOGLE: [IpAddr; 2] = [IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4))];
const QUAD9: [IpAddr; 2] = [IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), IpAddr::V4(Ipv4Addr::new(149, 112, 112, 112))];
const ADGUARD: [IpAddr; 2] = [IpAddr::V4(Ipv4Addr::new(94, 140, 14, 14)), IpAddr::V4(Ipv4Addr::new(94, 140, 15, 15))];

pub const PROVIDERS: &[Provider] = &[
    Provider { id: "system", label: "System default", servers: &[], https: None },
    Provider {
        id: "cloudflare",
        label: "Cloudflare",
        servers: &CLOUDFLARE,
        https: Some("https://cloudflare-dns.com/dns-query"),
    },
    Provider { id: "google", label: "Google", servers: &GOOGLE, https: Some("https://dns.google/dns-query") },
    Provider { id: "quad9", label: "Quad9", servers: &QUAD9, https: Some("https://dns.quad9.net/dns-query") },
    Provider {
        id: "adguard",
        label: "AdGuard",
        servers: &ADGUARD,
        https: Some("https://dns.adguard-dns.com/dns-query"),
    },
    Provider { id: "custom", label: "Custom", servers: &[], https: None },
];

pub fn provider(id: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.id.eq_ignore_ascii_case(id))
}

impl Resolver {
    pub fn describe(&self) -> String {
        match self.transport {
            Transport::System => "system resolver".into(),
            Transport::Udp => format!("{} over UDP ({})", self.label(), self.server_list()),
            Transport::Https => format!("{} over HTTPS ({})", self.label(), self.endpoint().unwrap_or("no endpoint")),
        }
    }

    pub fn label(&self) -> &str {
        provider(&self.provider).map(|p| p.label).unwrap_or("Custom")
    }

    pub fn server_list(&self) -> String {
        self.effective_servers().iter().map(|ip| ip.to_string()).collect::<Vec<_>>().join(", ")
    }

    pub fn effective_servers(&self) -> Vec<IpAddr> {
        if !self.servers.is_empty() {
            return self.servers.clone();
        }
        provider(&self.provider).map(|p| p.servers.to_vec()).unwrap_or_default()
    }

    pub fn endpoint(&self) -> Option<&'static str> {
        provider(&self.provider).and_then(|p| p.https)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.servers.len() <= 4, "at most four DNS servers can be configured");
        for server in &self.servers {
            ensure!(super::is_global(*server), "{server} is not a public DNS server address");
        }
        match self.transport {
            Transport::System => {}
            Transport::Udp => {
                ensure!(!self.effective_servers().is_empty(), "choose a DNS provider or enter a server address")
            }
            Transport::Https => {
                ensure!(self.endpoint().is_some(), "{} does not offer DNS over HTTPS", self.label());
                ensure!(
                    !self.effective_servers().is_empty(),
                    "DNS over HTTPS needs the provider's bootstrap addresses"
                );
            }
        }
        Ok(())
    }
}

fn encode_name(out: &mut Vec<u8>, host: &str) -> Result<()> {
    let host = host.trim_end_matches('.');
    ensure!(!host.is_empty() && host.len() <= 253, "{host} is not a resolvable name");
    for label in host.split('.') {
        let bytes = label.as_bytes();
        ensure!(!bytes.is_empty() && bytes.len() <= 63, "{host} has a label of unsupported length");
        ensure!(
            bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_'),
            "{host} is not an ASCII host name"
        );
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    Ok(())
}

pub fn query(host: &str, record: u16, id: u16) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(32 + host.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    encode_name(&mut out, host)?;
    out.extend_from_slice(&record.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    Ok(out)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn u8(&mut self) -> Result<u8> {
        let byte = *self.bytes.get(self.at).context("the DNS answer ended early")?;
        self.at += 1;
        Ok(byte)
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes([self.u8()?, self.u8()?]))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes([self.u8()?, self.u8()?, self.u8()?, self.u8()?]))
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(length).context("the DNS answer ended early")?;
        let slice = self.bytes.get(self.at..end).context("the DNS answer ended early")?;
        self.at = end;
        Ok(slice)
    }

    fn skip_name(&mut self) -> Result<()> {
        let mut hops = 0;
        loop {
            let length = self.u8()?;
            if length == 0 {
                return Ok(());
            }
            if length & 0xc0 == 0xc0 {
                self.u8()?;
                hops += 1;
                ensure!(hops <= 1, "the DNS answer contains a compression loop");
                return Ok(());
            }
            ensure!(length <= 63, "the DNS answer has a malformed name");
            self.take(length as usize)?;
        }
    }
}

#[derive(Debug)]
pub struct Answer {
    pub addresses: Vec<IpAddr>,
    pub ttl: u64,
}

pub fn parse(message: &[u8], id: u16) -> Result<Answer> {
    ensure!(message.len() >= 12 && message.len() <= MAX_MESSAGE_BYTES, "the DNS answer has an unsupported size");
    let mut cursor = Cursor { bytes: message, at: 0 };
    ensure!(cursor.u16()? == id, "the DNS answer does not match the question");
    let flags = cursor.u16()?;
    ensure!(flags & 0x8000 != 0, "the DNS answer is not a response");
    ensure!(flags & 0x0200 == 0, "the DNS answer was truncated");
    match flags & 0x000f {
        0 => {}
        3 => bail!("the name does not exist"),
        code => bail!("the resolver refused the question (code {code})"),
    }
    let questions = cursor.u16()?;
    let answers = cursor.u16()?;
    let _authority = cursor.u16()?;
    let _additional = cursor.u16()?;
    ensure!(questions <= 1, "the DNS answer holds more questions than were asked");
    for _ in 0..questions {
        cursor.skip_name()?;
        cursor.u16()?;
        cursor.u16()?;
    }
    let mut addresses = Vec::new();
    let mut ttl = MAX_TTL;
    for _ in 0..answers {
        cursor.skip_name()?;
        let record = cursor.u16()?;
        let class = cursor.u16()?;
        let this_ttl = cursor.u32()? as u64;
        let length = cursor.u16()? as usize;
        let data = cursor.take(length)?;
        if class != 1 {
            continue;
        }
        let address = match (record, length) {
            (1, 4) => Some(IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3]))),
            (28, 16) => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(data);
                Some(IpAddr::V6(Ipv6Addr::from(octets)))
            }
            _ => None,
        };
        if let Some(address) = address {
            ttl = ttl.min(this_ttl.clamp(MIN_TTL, MAX_TTL));
            addresses.push(address);
        }
    }
    ensure!(!addresses.is_empty(), "the resolver returned no address");
    Ok(Answer { addresses, ttl })
}

fn random_id() -> Result<u16> {
    let mut bytes = [0u8; 2];
    extras::random::fill(&mut bytes)
        .map_err(|error| anyhow::anyhow!("the operating system random source failed: {error}"))?;
    Ok(u16::from_be_bytes(bytes))
}

async fn over_udp(resolver: &Resolver, host: &str, bind: Option<IpAddr>) -> Result<Answer> {
    let servers = resolver.effective_servers();
    ensure!(!servers.is_empty(), "no DNS server is configured");
    let mut last = None;
    for server in servers {
        for record in [1u16, 28u16] {
            let id = random_id()?;
            let question = query(host, record, id)?;
            let local: SocketAddr = match (bind, server) {
                (Some(ip @ IpAddr::V4(_)), IpAddr::V4(_)) | (Some(ip @ IpAddr::V6(_)), IpAddr::V6(_)) => {
                    SocketAddr::new(ip, 0)
                }
                (_, IpAddr::V4(_)) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                (_, IpAddr::V6(_)) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            };
            let attempt = async {
                let socket = tokio::net::UdpSocket::bind(local)
                    .await
                    .with_context(|| format!("could not open a DNS socket on {local}"))?;
                socket
                    .connect(SocketAddr::new(server, 53))
                    .await
                    .with_context(|| format!("could not reach the DNS server {server}"))?;
                socket.send(&question).await.context("the DNS question could not be sent")?;
                let mut buffer = vec![0u8; MAX_MESSAGE_BYTES];
                let read = socket.recv(&mut buffer).await.context("the DNS server did not answer")?;
                parse(&buffer[..read], id)
            };
            match tokio::time::timeout(QUERY_TIMEOUT, attempt).await {
                Ok(Ok(answer)) => return Ok(answer),
                Ok(Err(error)) => last = Some(error),
                Err(_) => last = Some(anyhow::anyhow!("{server} did not answer within {}s", QUERY_TIMEOUT.as_secs())),
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("the configured DNS servers did not answer")))
}

struct Cached {
    addresses: Vec<IpAddr>,
    until: Instant,
}

fn cache() -> &'static Mutex<HashMap<String, Cached>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Cached>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn forget() {
    cache().lock().unwrap_or_else(|e| e.into_inner()).clear();
}

pub async fn resolve(resolver: &Resolver, host: &str, doh: Doh) -> Result<Vec<IpAddr>> {
    if resolver.transport == Transport::System {
        let addresses: Vec<IpAddr> = tokio::net::lookup_host((host, 0))
            .await
            .with_context(|| format!("failed to resolve {host}"))?
            .map(|address| address.ip())
            .collect();
        ensure!(!addresses.is_empty(), "{host} has no resolved address");
        return Ok(addresses);
    }
    let key = format!("{:?}|{}|{}|{host}", resolver.transport, resolver.provider, resolver.server_list());
    let hit = cache().lock().unwrap_or_else(|e| e.into_inner()).get(&key).map(|hit| (hit.addresses.clone(), hit.until));
    if let Some((addresses, until)) = hit {
        let now = Instant::now();
        if until > now {
            return Ok(addresses);
        }
        // An expired answer still opens the page at once while a fresh one is fetched beside it, as browsers do.
        if now < until + STALE {
            tokio::spawn(lookup(resolver.clone(), host.to_string(), key, doh));
            return Ok(addresses);
        }
    }
    lookup(resolver.clone(), host.to_string(), key, doh).await.map_err(|error| anyhow::anyhow!(error))
}

/// DNS over HTTPS needs the HTTP client, which needs this resolver for every other name, so the caller hands the
/// exchange in.
pub type Doh = fn(Resolver, String, Option<IpAddr>) -> futures_util::future::BoxFuture<'static, Result<Answer>>;

/// How long an expired answer may still be used while it is refreshed.
const STALE: Duration = Duration::from_secs(3600);

type Lookup =
    futures_util::future::Shared<futures_util::future::BoxFuture<'static, std::result::Result<Vec<IpAddr>, String>>>;

/// One question per host at a time: the many connections a page opens together share a single lookup.
fn lookup(resolver: Resolver, host: String, key: String, doh: Doh) -> Lookup {
    use futures_util::FutureExt;
    static PENDING: OnceLock<Mutex<HashMap<String, Lookup>>> = OnceLock::new();
    let pending = PENDING.get_or_init(|| Mutex::new(HashMap::new()));
    let mut waiting = pending.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(running) = waiting.get(&key) {
        return running.clone();
    }
    let name = key.clone();
    let running = async move {
        let answer = async {
            let bind = bound_address(&resolver.interface)?;
            match resolver.transport {
                Transport::Https => doh(resolver.clone(), host.clone(), bind).await,
                _ => over_udp(&resolver, &host, bind).await,
            }
        }
        .await;
        pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&name);
        let answer = answer.map_err(|error| format!("{error:#}"))?;
        let mut cache = cache().lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= CACHE_ENTRIES {
            cache.clear();
        }
        cache.insert(
            name,
            Cached { addresses: answer.addresses.clone(), until: Instant::now() + Duration::from_secs(answer.ttl) },
        );
        Ok(answer.addresses)
    }
    .boxed()
    .shared();
    waiting.insert(key, running.clone());
    running
}

#[derive(Debug, Clone, Serialize)]
pub struct Interface {
    pub id: String,
    pub label: String,
    pub address: IpAddr,
}

fn kind_of(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.contains("wi-fi") || lower.contains("wifi") || lower.contains("wlan") || lower.contains("wireless") {
        "wifi"
    } else if lower.contains("tun")
        || lower.contains("tap")
        || lower.contains("vpn")
        || lower.contains("wg")
        || lower.contains("ppp")
    {
        "vpn"
    } else if lower.contains("ethernet") || lower.starts_with("eth") || lower.contains("lan") {
        "ethernet"
    } else {
        "other"
    }
}

pub fn interfaces() -> Vec<Interface> {
    let networks = sysinfo::Networks::new_with_refreshed_list();
    let mut out = Vec::new();
    for (name, data) in networks.iter() {
        for network in data.ip_networks() {
            if network.addr.is_loopback() || !matches!(network.addr, IpAddr::V4(_)) {
                continue;
            }
            if network.addr.is_unspecified() {
                continue;
            }
            out.push(Interface { id: kind_of(name).to_string(), label: name.to_string(), address: network.addr });
        }
    }
    out.sort_by(|a, b| a.label.cmp(&b.label));
    out
}

pub fn bound_address(interface: &str) -> Result<Option<IpAddr>> {
    if interface.is_empty() || interface.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    let found = interfaces();
    if let Some(hit) = found.iter().find(|i| i.label.eq_ignore_ascii_case(interface)) {
        return Ok(Some(hit.address));
    }
    let hit = found
        .iter()
        .find(|i| i.id.eq_ignore_ascii_case(interface))
        .with_context(|| format!("no {interface} interface with an address was found"))?;
    Ok(Some(hit.address))
}
