//! The policy every connection goes through, and the shared clients that follow it.

use crate::compat::{self, Client, Url};
use crate::{Destination, connect, dns, firewall, is_global, is_lan};
use anyhow::{Context, Result, anyhow, bail, ensure};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;
use url::Host;

pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const ERROR_BODY_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Mode {
    Deny,
    Allow,
    Allowlist,
    Blocklist,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Policy {
    pub mode: Mode,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub resolver: dns::Resolver,
    #[serde(default)]
    pub firewall: Vec<firewall::Rule>,
    #[serde(default = "trackers_blocked")]
    pub block_trackers: bool,
}

fn trackers_blocked() -> bool {
    true
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            mode: Mode::Deny,
            domains: Vec::new(),
            resolver: dns::Resolver::default(),
            firewall: Vec::new(),
            block_trackers: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Protections {
    pub https_upgrade: bool,
    pub block_redirects: bool,
    pub dns_rebinding: bool,
}

pub const PROTECTIONS: Protections = Protections { https_upgrade: true, block_redirects: true, dns_rebinding: true };

pub fn refuse_weakening(https_upgrade: bool, block_redirects: bool, dns_rebinding: bool) -> Result<()> {
    let mut off = Vec::new();
    if !https_upgrade {
        off.push("the HTTPS upgrade");
    }
    if !block_redirects {
        off.push("cross-domain redirect blocking");
    }
    if !dns_rebinding {
        off.push("DNS rebinding protection");
    }
    ensure!(off.is_empty(), "{} cannot be turned off: Cascade enforces it for every request", off.join(", "));
    Ok(())
}

static ACTIVE_RESOLVER: OnceLock<std::sync::RwLock<dns::Resolver>> = OnceLock::new();

fn resolver_slot() -> &'static std::sync::RwLock<dns::Resolver> {
    ACTIVE_RESOLVER.get_or_init(|| std::sync::RwLock::new(dns::Resolver::default()))
}

pub fn active_resolver() -> dns::Resolver {
    resolver_slot().read().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn use_resolver(resolver: dns::Resolver) {
    let mut slot = resolver_slot().write().unwrap_or_else(|e| e.into_inner());
    if *slot != resolver {
        dns::forget();
        *slot = resolver;
    }
}

impl Mode {
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "deny" => Ok(Self::Deny),
            "allow" => Ok(Self::Allow),
            "allowlist" => Ok(Self::Allowlist),
            "blocklist" => Ok(Self::Blocklist),
            _ => bail!("unsupported network mode: {value}"),
        }
    }
}

pub fn matches_domain(host: &str, rule: &str) -> bool {
    if !host.is_ascii() || !rule.is_ascii() {
        return false;
    }
    let h = host.trim_end_matches('.');
    let r = rule.trim_start_matches('.').trim_end_matches('.');
    if r.is_empty() {
        return false;
    }
    if h.eq_ignore_ascii_case(r) {
        return true;
    }
    h.len() > r.len() && h.as_bytes()[h.len() - r.len() - 1] == b'.' && h[h.len() - r.len()..].eq_ignore_ascii_case(r)
}

fn is_ascii_hostname(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

fn is_loopback_name(domain: &str) -> bool {
    let d = domain.trim_end_matches('.');
    d.eq_ignore_ascii_case("localhost") || matches_domain(d, "localhost")
}

fn policy_permits(policy: &Policy, name: &str) -> bool {
    let listed = policy.domains.iter().any(|rule| matches_domain(name, rule) || rule.eq_ignore_ascii_case(name));
    match policy.mode {
        Mode::Deny => false,
        Mode::Allow => true,
        Mode::Allowlist => listed,
        Mode::Blocklist => !listed,
    }
}

pub fn check_url(policy: &Policy, url: &Url, destination: Destination) -> Result<()> {
    if !url.username().is_empty() || url.password().is_some() {
        bail!("network URLs with embedded credentials are not allowed");
    }
    let host = url.host().context("network URL has no host")?;
    firewall::check_url(
        url.host_str().unwrap_or_default().trim_start_matches('[').trim_end_matches(']'),
        url.port_or_known_default(),
        url.scheme(),
    )?;
    match destination {
        Destination::Public => {
            if url.scheme() != "https" {
                bail!("Cascade-managed network access requires HTTPS");
            }
            match host {
                Host::Domain(domain) => {
                    if !is_ascii_hostname(domain) {
                        bail!("network host is not a valid ASCII hostname");
                    }
                    if is_loopback_name(domain) {
                        bail!("loopback hostnames are not public network destinations");
                    }
                    if !policy_permits(policy, domain.trim_end_matches('.')) {
                        bail!("Cascade network policy denied {domain}");
                    }
                }
                Host::Ipv4(ip) => check_public_ip(policy, IpAddr::V4(ip))?,
                Host::Ipv6(ip) => check_public_ip(policy, IpAddr::V6(ip))?,
            }
        }
        Destination::Lan => {
            if !matches!(url.scheme(), "http" | "https") {
                bail!("local network connectors must use HTTP or HTTPS");
            }
            let name = match host {
                Host::Domain(domain) => {
                    if !is_ascii_hostname(domain) {
                        bail!("network host is not a valid ASCII hostname");
                    }
                    domain.trim_end_matches('.').to_string()
                }
                Host::Ipv4(ip) => {
                    if !is_lan(IpAddr::V4(ip)) {
                        bail!("{ip} is not a local network address");
                    }
                    ip.to_string()
                }
                Host::Ipv6(ip) => {
                    if !is_lan(IpAddr::V6(ip)) {
                        bail!("{ip} is not a local network address");
                    }
                    ip.to_string()
                }
            };
            if !policy_permits(policy, &name) {
                bail!("Cascade network policy denied {name}; allow it before connecting a local device");
            }
        }
        Destination::Loopback => {
            if !matches!(url.scheme(), "http" | "https") {
                bail!("local provider transport must be HTTP or HTTPS");
            }
            let loopback = match host {
                Host::Domain(domain) => domain.trim_end_matches('.').eq_ignore_ascii_case("localhost"),
                Host::Ipv4(ip) => ip.is_loopback(),
                Host::Ipv6(ip) => ip.is_loopback(),
            };
            if !loopback {
                bail!("local provider address must be a loopback address");
            }
        }
    }
    Ok(())
}

fn check_public_ip(policy: &Policy, ip: IpAddr) -> Result<()> {
    if !is_global(ip) {
        bail!("network destination {ip} is not a public address");
    }
    if !policy_permits(policy, &ip.to_string()) {
        bail!("Cascade network policy denied {ip}");
    }
    Ok(())
}

pub fn allowed(policy: &Policy, url: &Url) -> bool {
    check_url(policy, url, Destination::Public).is_ok()
}

pub fn normalize_domains<I: IntoIterator<Item = String>>(domains: I) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for raw in domains {
        let trimmed = raw.trim().trim_start_matches("*.").trim_matches('.');
        if trimmed.is_empty() {
            continue;
        }
        match Host::parse(trimmed) {
            Ok(Host::Domain(domain)) if is_ascii_hostname(&domain) => out.push(domain.to_ascii_lowercase()),
            _ => bail!("invalid domain rule: {}", raw.trim()),
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

fn policy_path(workspace: &Path) -> PathBuf {
    workspace.join(".cascade").join("network.json")
}

static POLICY: extras::fs::FileMemo<Option<Result<Policy, String>>> = extras::fs::FileMemo::new();

pub fn load(workspace: &Path) -> Result<Policy> {
    let p = policy_path(workspace);
    if !p.exists() {
        return Ok(Policy::default());
    }
    let mut fresh = false;
    let loaded = POLICY.get(&p, || {
        fresh = true;
        Some(
            std::fs::read(&p)
                .map_err(anyhow::Error::from)
                .and_then(|b| serde_json::from_slice::<Policy>(&b).map_err(anyhow::Error::from))
                .map_err(|e| format!("invalid network policy file {}: {e:#}", p.display())),
        )
    });
    let policy =
        loaded.unwrap_or_else(|| Err("network policy could not be read".into())).map_err(|e| anyhow::anyhow!(e))?;
    if fresh {
        use_resolver(policy.resolver.clone());
        firewall::install(&policy.firewall, policy.block_trackers);
    }
    Ok(policy)
}

pub fn save(workspace: &Path, policy: &Policy) -> Result<()> {
    firewall::validate(&policy.firewall)?;
    POLICY.forget(&policy_path(workspace));
    extras::fs::write_kept(&policy_path(workspace), &serde_json::to_vec_pretty(policy)?)?;
    use_resolver(policy.resolver.clone());
    firewall::install(&policy.firewall, policy.block_trackers);
    Ok(())
}

pub fn set_firewall(workspace: &Path, rules: Vec<firewall::Rule>, block_trackers: bool) -> Result<Policy> {
    firewall::validate(&rules)?;
    let mut policy = load(workspace)?;
    policy.firewall = rules;
    policy.block_trackers = block_trackers;
    save(workspace, &policy)?;
    Ok(policy)
}

pub fn set_resolver(workspace: &Path, resolver: dns::Resolver) -> Result<Policy> {
    resolver.validate()?;
    let mut policy = load(workspace)?;
    policy.resolver = resolver;
    save(workspace, &policy)?;
    Ok(policy)
}

/// Sets the mode and the domain list and saves the policy. The harness also records the mode in its settings.
pub fn update(workspace: &Path, mode: Mode, domains: Vec<String>) -> Result<Policy> {
    let current = load(workspace).unwrap_or_default();
    let policy = Policy { mode, domains: normalize_domains(domains)?, ..current };
    save(workspace, &policy)?;
    Ok(policy)
}

pub async fn resolve_checked(host: &str, destination: Destination) -> Result<Vec<SocketAddr>> {
    let resolver = match destination {
        Destination::Public => active_resolver(),
        Destination::Loopback | Destination::Lan => dns::Resolver::default(),
    };
    let addresses: Vec<SocketAddr> = dns::resolve(&resolver, host, crate::doh::over_https)
        .await?
        .into_iter()
        .map(|ip| SocketAddr::new(ip, 0))
        .collect();
    if addresses.is_empty() {
        bail!("{host} has no resolved address");
    }
    let permitted = |ip: IpAddr| match destination {
        Destination::Public => is_global(ip),
        Destination::Loopback => ip.is_loopback(),
        Destination::Lan => is_lan(ip),
    };
    if let Some(bad) = addresses.iter().find(|x| !permitted(x.ip())) {
        bail!("{host} resolves to a disallowed address {}", bad.ip());
    }
    firewall::check_host(host, None)?;
    for address in &addresses {
        firewall::check_ip(host, address.ip())?;
    }
    Ok(addresses)
}

fn shared_options(read_timeout: Duration, idle: Duration, user_agent: &str) -> crate::client::Options {
    crate::client::Options {
        connect: connect::Options { timeout: Duration::from_secs(10), ..connect::Options::default() },
        read_timeout,
        idle_timeout: idle,
        max_idle_per_host: 8,
        user_agent: user_agent.to_string(),
        decompress: true,
        // Cascade-managed requests never follow redirects; callers see the 3xx and decide.
        redirects: 0,
    }
}

/// The shared client for one destination: HTTPS only for public hosts, every address checked by the policy
/// resolver and the firewall, no redirects, connections kept for reuse.
pub fn client(destination: Destination) -> &'static Client {
    static PUBLIC: OnceLock<Client> = OnceLock::new();
    static LOOPBACK: OnceLock<Client> = OnceLock::new();
    static LAN: OnceLock<Client> = OnceLock::new();
    let cell = match destination {
        Destination::Public => &PUBLIC,
        Destination::Loopback => &LOOPBACK,
        Destination::Lan => &LAN,
    };
    cell.get_or_init(|| {
        let options = shared_options(
            Duration::from_secs(120),
            Duration::from_secs(60),
            concat!("cascade/", env!("CARGO_PKG_VERSION")),
        );
        Client::for_destination(destination, options, None)
    })
}

/// A client with its own connection pool and user agent, for requests that must not be linked to others.
pub fn ephemeral_client(user_agent: &str) -> Result<Client> {
    ensure!(!user_agent.contains(['\r', '\n']), "the user agent has line breaks");
    let options = shared_options(Duration::from_secs(20), Duration::from_secs(15), user_agent);
    Ok(Client::for_destination(Destination::Public, options, Some(Duration::from_secs(20))))
}

pub async fn ensure_success(response: compat::Response) -> Result<compat::Response> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    if status.is_redirection() {
        bail!("request returned {status}; redirects are not followed by Cascade-managed requests");
    }
    let body = read_prefix(response, ERROR_BODY_BYTES).await.unwrap_or_default();
    let text = String::from_utf8_lossy(&body);
    let text = text.trim();
    if text.is_empty() {
        bail!("request failed with status {status}");
    }
    bail!("request failed with status {status}: {text}")
}

pub async fn read_limited(response: compat::Response, limit: usize) -> Result<Vec<u8>> {
    if response.content_length().is_some_and(|x| x > limit as u64) {
        bail!("network response exceeds {limit} byte safety limit");
    }
    let mut body = Vec::with_capacity(response.content_length().map_or(0, |x| x as usize).min(1024 * 1024));
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if body.len().saturating_add(chunk.len()) > limit {
            bail!("network response exceeds {limit} byte safety limit");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn read_prefix(response: compat::Response, limit: usize) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        let take = chunk.len().min(limit - body.len());
        body.extend_from_slice(&chunk[..take]);
        if body.len() == limit {
            break;
        }
    }
    Ok(body)
}

pub async fn request_json(
    policy: &Policy,
    destination: Destination,
    method: compat::Method,
    url: &str,
    body: Option<&serde_json::Value>,
    bearer: Option<&str>,
) -> Result<serde_json::Value> {
    let parsed = Url::parse(url)?;
    let destination = match destination {
        Destination::Public if parsed.scheme() == "http" => bail!("{url} must use HTTPS"),
        other => other,
    };
    check_url(policy, &parsed, destination)?;
    let mut request = client(destination)
        .request(method, parsed)
        .timeout(Duration::from_secs(30))
        .header("accept", "application/json");
    if let Some(body) = body {
        request = request.header("content-type", "application/json").body(serde_json::to_vec(body)?);
    }
    if let Some(token) = bearer.map(str::trim).filter(|t| !t.is_empty()) {
        let mut value = compat::header::HeaderValue::from_str(&format!("Bearer {token}"))
            .context("token contains invalid header characters")?;
        value.set_sensitive(true);
        request = request.header(compat::header::AUTHORIZATION, value);
    }
    let response = request.send().await?;
    let bytes = read_limited(ensure_success(response).await?, MAX_RESPONSE_BYTES).await?;
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(serde_json::Value::Null);
    }
    match serde_json::from_slice(&bytes) {
        Ok(value) => Ok(value),
        Err(_) => Ok(serde_json::Value::String(String::from_utf8_lossy(&bytes).into_owned())),
    }
}

pub async fn send_json(policy: &Policy, url: &str, body: String, bearer_env: Option<&str>) -> Result<String> {
    let url = Url::parse(url)?;
    check_url(policy, &url, Destination::Public)?;
    let mut request = client(Destination::Public)
        .post(url)
        .timeout(Duration::from_secs(60))
        .header("content-type", "application/json")
        .header("accept", "application/json,text/plain;q=0.9,*/*;q=0.1")
        .body(body);
    if let Some(name) = bearer_env {
        let key = std::env::var(name).with_context(|| format!("environment variable {name} is not set"))?;
        let key = key.trim();
        if !key.is_empty() {
            let mut value = compat::header::HeaderValue::from_str(&format!("Bearer {key}"))
                .context("token contains invalid header characters")?;
            value.set_sensitive(true);
            request = request.header(compat::header::AUTHORIZATION, value);
        }
    }
    let response = request.send().await?;
    let body = read_limited(ensure_success(response).await?, MAX_RESPONSE_BYTES).await?;
    String::from_utf8(body).map_err(|_| anyhow!("network response is not valid UTF-8"))
}
