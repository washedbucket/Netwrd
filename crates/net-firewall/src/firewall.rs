//! The per-part firewall: rules that allow or block hosts for one part of Cascade (chat, tools, the browser, commands,
//! search...), checked on top of the network policy, with a short log of what was decided.

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::{Mutex, RwLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Block,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    Browser,
    Assistant,
    Commands,
    Search,
    Models,
    Connectors,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub action: Action,
    pub target: String,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub parts: Vec<Part>,
    #[serde(default)]
    pub schemes: Vec<String>,
    #[serde(default)]
    pub note: String,
    #[serde(default = "enabled")]
    pub enabled: bool,
}

fn enabled() -> bool {
    true
}

#[derive(Debug, Clone, Default)]
struct Active {
    rules: Vec<Rule>,
    trackers: bool,
}

static ACTIVE: RwLock<Active> = RwLock::new(Active { rules: Vec::new(), trackers: false });

pub const MAX_RULES: usize = 512;
const LOG_SIZE: usize = 600;
const SCHEMES: [&str; 5] = ["http", "https", "ws", "wss", "dns"];

tokio::task_local! {
    static PART: Part;
}

pub async fn within<F: std::future::Future>(part: Part, work: F) -> F::Output {
    PART.scope(part, work).await
}

fn current() -> Part {
    PART.try_with(|p| *p).unwrap_or(Part::Other)
}

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub at: chrono::DateTime<chrono::Utc>,
    pub part: Part,
    pub host: String,
    pub port: Option<u16>,
    pub scheme: Option<String>,
    pub blocked: bool,
    pub rule: Option<String>,
}

static LOG: Mutex<VecDeque<Entry>> = Mutex::new(VecDeque::new());
static QUIET: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Marks a host as Cascade's own plumbing (a model provider's API): allowed requests to it stay out of the log.
pub fn quiet(host: &str) {
    let host = host.to_ascii_lowercase();
    let mut list = QUIET.lock().unwrap_or_else(|e| e.into_inner());
    if !list.contains(&host) && list.len() < 256 {
        list.push(host);
    }
}

/// The log shows what the assistant reached. Model downloads and APIs, the browser you drive yourself and other
/// app traffic are logged only when a rule blocks them.
fn shown(entry: &Entry) -> bool {
    entry.blocked
        || !(matches!(entry.part, Part::Models | Part::Browser | Part::Other)
            || QUIET.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|h| h.eq_ignore_ascii_case(&entry.host)))
}

fn record(entry: Entry) {
    if !shown(&entry) {
        return;
    }
    let mut log = LOG.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(last) = log.back()
        && last.host == entry.host
        && last.part == entry.part
        && last.blocked == entry.blocked
        && (entry.at - last.at).num_milliseconds() < 1500
    {
        return;
    }
    if log.len() >= LOG_SIZE {
        log.pop_front();
    }
    log.push_back(entry);
}

pub fn log() -> Vec<Entry> {
    LOG.lock().unwrap_or_else(|e| e.into_inner()).iter().rev().cloned().collect()
}

pub fn clear_log() {
    LOG.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

enum Target {
    Any,
    Host(String),
    Net(IpAddr, u8),
}

fn parse(target: &str) -> Option<Target> {
    let target = target.trim().to_ascii_lowercase();
    if target == "*" {
        return Some(Target::Any);
    }
    if let Some((ip, bits)) = target.split_once('/') {
        let ip: IpAddr = ip.parse().ok()?;
        let bits: u8 = bits.parse().ok()?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        return (bits <= max).then_some(Target::Net(ip, bits));
    }
    if let Ok(ip) = target.parse::<IpAddr>() {
        return Some(Target::Net(ip, if ip.is_ipv4() { 32 } else { 128 }));
    }
    let bare = target.strip_prefix("*.").unwrap_or(&target);
    (!bare.is_empty() && bare.len() <= 253 && bare.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'))
        .then(|| Target::Host(target.clone()))
}

pub fn validate(rules: &[Rule]) -> Result<()> {
    ensure!(rules.len() <= MAX_RULES, "the firewall holds at most {MAX_RULES} rules");
    for rule in rules {
        if parse(&rule.target).is_none() {
            bail!("{} is not *, a host, *.domain, IP address or CIDR range", rule.target);
        }
        ensure!(
            rule.ports.len() <= 32 && rule.note.len() <= 200,
            "rule {} has too many ports or too long a note",
            rule.target
        );
        ensure!(
            rule.schemes.iter().all(|s| SCHEMES.contains(&s.as_str())),
            "rule {} names an unknown protocol; use http, https, ws, wss or dns",
            rule.target
        );
        ensure!(
            rule.target != "*"
                || !rule.parts.is_empty()
                || !rule.schemes.is_empty()
                || !rule.ports.is_empty()
                || rule.action == Action::Allow,
            "a rule for every host must be narrowed to a part of Cascade, a protocol or a port"
        );
    }
    Ok(())
}

fn in_net(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - u32::from(bits)) };
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - u32::from(bits)) };
            u128::from(a) & mask == u128::from(b) & mask
        }
        _ => false,
    }
}

fn host_matches(host: &str, pattern: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(base) => host == base || host.ends_with(&format!(".{base}")),
        None => host == pattern || host.ends_with(&format!(".{pattern}")),
    }
}

pub struct Request<'a> {
    pub host: Option<&'a str>,
    pub ip: Option<IpAddr>,
    pub port: Option<u16>,
    pub scheme: Option<&'a str>,
    pub part: Part,
}

fn verdict(request: &Request<'_>) -> Option<(Action, String)> {
    let active = ACTIVE.read().unwrap_or_else(|e| e.into_inner());
    let host = request.host.map(|h| h.trim_end_matches('.').to_ascii_lowercase());
    for rule in active.rules.iter().filter(|r| r.enabled) {
        if !rule.ports.is_empty() && request.port.is_some_and(|p| !rule.ports.contains(&p)) {
            continue;
        }
        if !rule.parts.is_empty() && !rule.parts.contains(&request.part) {
            continue;
        }
        if !rule.schemes.is_empty() && !request.scheme.is_some_and(|s| rule.schemes.iter().any(|r| r == s)) {
            continue;
        }
        let hit = match parse(&rule.target) {
            Some(Target::Any) => true,
            Some(Target::Host(pattern)) => host.as_deref().is_some_and(|h| host_matches(h, &pattern)),
            Some(Target::Net(net, bits)) => {
                request.ip.is_some_and(|ip| in_net(ip, net, bits))
                    || host.as_deref().and_then(|h| h.parse::<IpAddr>().ok()).is_some_and(|ip| in_net(ip, net, bits))
            }
            None => false,
        };
        if hit {
            return Some((
                rule.action,
                if rule.note.is_empty() { rule.target.clone() } else { format!("{} ({})", rule.target, rule.note) },
            ));
        }
    }
    if active.trackers && host.as_deref().is_some_and(super::privacy::is_tracker) {
        return Some((Action::Block, "the tracker list".into()));
    }
    None
}

pub fn check(request: Request<'_>) -> Result<()> {
    let outcome = verdict(&request);
    let blocked = matches!(outcome, Some((Action::Block, _)));
    let name = request.host.map(str::to_string).or_else(|| request.ip.map(|ip| ip.to_string())).unwrap_or_default();
    record(Entry {
        at: chrono::Utc::now(),
        part: request.part,
        host: name.clone(),
        port: request.port,
        scheme: request.scheme.map(str::to_string),
        blocked,
        rule: outcome.as_ref().map(|(_, by)| by.clone()),
    });
    if let Some((Action::Block, by)) = outcome {
        bail!("the Cascade firewall blocked {name} (rule: {by})");
    }
    Ok(())
}

pub fn check_url(host: &str, port: Option<u16>, scheme: &str) -> Result<()> {
    check(Request { host: Some(host), ip: None, port, scheme: Some(scheme), part: current() })
}

pub fn check_host(host: &str, port: Option<u16>) -> Result<()> {
    check(Request { host: Some(host), ip: None, port, scheme: None, part: current() })
}

pub fn check_ip(host: &str, ip: IpAddr) -> Result<()> {
    if let Some((Action::Block, by)) =
        verdict(&Request { host: None, ip: Some(ip), port: None, scheme: None, part: current() })
    {
        bail!("the Cascade firewall blocked {host} at {ip} (rule: {by})");
    }
    Ok(())
}

pub fn install(rules: &[Rule], trackers: bool) {
    let mut active = ACTIVE.write().unwrap_or_else(|e| e.into_inner());
    active.rules = rules.to_vec();
    active.trackers = trackers;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(target: &str) -> Rule {
        Rule {
            action: Action::Block,
            target: target.into(),
            ports: Vec::new(),
            parts: Vec::new(),
            schemes: Vec::new(),
            note: String::new(),
            enabled: true,
        }
    }

    #[test]
    fn narrows_rules_by_part_and_protocol() {
        let mut sockets = rule("*");
        sockets.schemes = vec!["wss".into()];
        sockets.parts = vec![Part::Browser];
        let mut assistant = rule("example.com");
        assistant.parts = vec![Part::Assistant];
        validate(&[sockets.clone(), assistant.clone()]).unwrap();
        assert!(validate(&[rule("*")]).is_err());
        install(&[sockets, assistant], false);
        let page = |scheme| {
            verdict(&Request {
                host: Some("cdn.test"),
                ip: None,
                port: Some(443),
                scheme: Some(scheme),
                part: Part::Browser,
            })
        };
        assert!(page("wss").is_some());
        assert!(page("https").is_none());
        let site = |part| verdict(&Request { host: Some("www.example.com"), ip: None, port: None, scheme: None, part });
        assert!(site(Part::Assistant).is_some());
        assert!(site(Part::Browser).is_none());
        install(&[], false);
    }
}
