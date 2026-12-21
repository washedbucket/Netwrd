//! The Cascade network stack, on its own so any program can use it without the rest of Cascade.
//!
//! - Policy (this file): a mode (deny, allow, allowlist or blocklist), domain rules, protections (HTTPS only, no
//!   redirects to other hosts, DNS rebinding checks) and address checks that keep public requests away from private
//!   networks. Every connection below goes through it.
//! - [`dns`]: the resolver (DNS over HTTPS, TLS or UDP, or the system's) with a cache and rebinding checks.
//! - [`firewall`]: per-part allow and block rules with a log.
//! - [`connect`]: TCP with Happy Eyeballs, through [`proxy`] (SOCKS5, HTTP CONNECT) when one is set.
//! - [`tls`]: TLS with the operating system's roots, for clients and servers on the TLS written in [`tls13`]; [`stream`] joins plain and TLS connections.
//! - [`client`]: an HTTP/1.1 client with a connection pool, chunked bodies, gzip and same-origin redirects.
//! - [`http`] and [`server`]: a bounded HTTP/1.1 parser and a keep-alive server with TLS and WebSocket upgrades.
//! - [`ws`]: WebSocket for both sides.
//! - [`ssh`]: an SSH client (key exchange, AEAD packets, keys and the agent, sessions, remote forwarding).
//! - [`fetch`], [`search`], [`privacy`], [`owner`]: page fetching with an encrypted cache, web search, URL clean-up
//!   and tracker lists, and which local process owns a connection.
//! - [`compat`]: reqwest's interface on the client above, so the crates that grew up on reqwest run without it; the
//!   shared clients ([`client()`], [`ephemeral_client`], [`rotating_client`]) are of this kind.

use anyhow::{Context, Result, bail, ensure};
use clap::Subcommand;
use compat::{Client, Url};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use url::Host;

pub use net_address::address;
pub use net_client::client;
pub use net_client::compat;
pub use net_client::connect;
pub use net_client::doh;
pub use net_client::policy;
pub use net_dns::dns;
pub use net_fetch::fetch;
pub use net_firewall::firewall;
pub use net_http::http;
pub use net_owner::owner;
pub use net_privacy::privacy;
pub use net_protocols::{ftp, http2, mail, mqtt, small, xet};
pub use net_proxy::proxy;
pub use net_search::search;
pub use net_server::server;
pub use net_ssh::ssh;
pub use net_tcp::tcp;
pub use net_tls::stream;
pub use net_tls::tls;
pub use net_tls::tls13;
pub use net_websocket::ws;

pub use address::{Destination, is_global, is_lan};
pub use policy::*;

#[derive(Subcommand, Debug)]
pub enum NetworkCommand {
    Show,
    Deny,
    Allow,
    Allowlist {
        domains: Vec<String>,
    },
    Blocklist {
        domains: Vec<String>,
    },
    Check {
        url: String,
    },
    Search {
        query: Vec<String>,
        #[arg(long, default_value_t = 2)]
        engines: usize,
        #[arg(long, default_value_t = 8)]
        limit: usize,
    },
    Dns {
        provider: Option<String>,
        #[arg(long)]
        transport: Option<String>,
        #[arg(long)]
        server: Vec<String>,
        #[arg(long)]
        interface: Option<String>,
        #[arg(long)]
        interfaces: bool,
        #[arg(long)]
        resolve: Option<String>,
    },
    Fetch {
        urls: Vec<String>,
        #[arg(long, default_value_t = 512)]
        max_kb: usize,
        #[arg(long, default_value_t = 64)]
        budget_mb: u64,
        #[arg(long, default_value_t = 6)]
        concurrency: usize,
        #[arg(long)]
        no_cache: bool,
        #[arg(long)]
        raw: bool,
    },
}

pub async fn handle(workspace: &Path, cmd: NetworkCommand) -> Result<()> {
    let current = load(workspace)?;
    let policy = match cmd {
        NetworkCommand::Fetch { urls, max_kb, budget_mb, concurrency, no_cache, raw } => {
            if urls.is_empty() {
                bail!("give at least one URL to fetch");
            }
            let options = fetch::FetchOptions {
                max_bytes: max_kb.clamp(1, 16 * 1024) * 1024,
                extract_text: !raw,
                cache: !no_cache,
                ..fetch::FetchOptions::default()
            };
            let budget = Arc::new(fetch::Budget::new((urls.len() as u64).saturating_mul(2), budget_mb.max(1) << 20));
            let fetcher = fetch::Fetcher::new(workspace, current, options, budget);
            let results = fetcher.get_many(&urls, concurrency).await;
            let pages: Vec<serde_json::Value> = urls
                .iter()
                .zip(results)
                .map(|(url, result)| match result {
                    Ok(page) => serde_json::to_value(page).unwrap_or_default(),
                    Err(error) => serde_json::json!({ "url": url, "error": format!("{error:#}") }),
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &serde_json::json!({ "pages": pages, "usage": fetcher.budget().usage() })
                )?
            );
            return Ok(());
        }
        NetworkCommand::Search { query, engines, limit } => {
            let report = search::search(&current, &query.join(" "), engines, limit).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            return Ok(());
        }
        NetworkCommand::Dns { provider, transport, server, interface, interfaces, resolve } => {
            if interfaces {
                println!("{}", serde_json::to_string_pretty(&dns::interfaces())?);
                return Ok(());
            }
            let mut resolver = current.resolver.clone();
            if let Some(provider) = provider {
                ensure!(dns::provider(&provider).is_some(), "unknown DNS provider: {provider}");
                resolver.provider = provider.to_ascii_lowercase();
                if resolver.provider == "system" {
                    resolver.transport = dns::Transport::System;
                } else if resolver.transport == dns::Transport::System {
                    resolver.transport = dns::Transport::Udp;
                }
            }
            if let Some(transport) = transport {
                resolver.transport = match transport.to_ascii_lowercase().as_str() {
                    "system" => dns::Transport::System,
                    "udp" => dns::Transport::Udp,
                    "https" | "doh" => dns::Transport::Https,
                    other => bail!("unsupported DNS transport: {other}"),
                };
            }
            if !server.is_empty() {
                resolver.servers = server
                    .iter()
                    .map(|value| value.parse::<IpAddr>().with_context(|| format!("{value} is not an IP address")))
                    .collect::<Result<Vec<_>>>()?;
            }
            if let Some(interface) = interface {
                dns::bound_address(&interface)?;
                resolver.interface = interface;
            }
            let policy = set_resolver(workspace, resolver)?;
            if let Some(host) = resolve {
                let addresses = resolve_checked(&host, Destination::Public).await?;
                println!(
                    "{} resolves through {} to {}",
                    host,
                    policy.resolver.describe(),
                    addresses.iter().map(|a| a.ip().to_string()).collect::<Vec<_>>().join(", ")
                );
                return Ok(());
            }
            policy
        }
        NetworkCommand::Show => current,
        NetworkCommand::Deny => update(workspace, Mode::Deny, current.domains)?,
        NetworkCommand::Allow => update(workspace, Mode::Allow, current.domains)?,
        NetworkCommand::Allowlist { domains } => update(workspace, Mode::Allowlist, domains)?,
        NetworkCommand::Blocklist { domains } => update(workspace, Mode::Blocklist, domains)?,
        NetworkCommand::Check { url } => {
            let parsed = Url::parse(&url)?;
            check_url(&current, &parsed, Destination::Public)?;
            let host = parsed.host_str().context("network URL has no host")?;
            if matches!(parsed.host(), Some(Host::Domain(_))) {
                let addresses = resolve_checked(host, Destination::Public).await?;
                println!("allowed {} ({} public addresses)", parsed, addresses.len());
            } else {
                println!("allowed {parsed}");
            }
            return Ok(());
        }
    };
    println!("{}", serde_json::to_string_pretty(&policy)?);
    Ok(())
}

pub fn rotating_client(lifetime: Duration) -> Result<Client> {
    static SLOT: std::sync::Mutex<Option<(std::time::Instant, Client)>> = std::sync::Mutex::new(None);
    let mut slot = SLOT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((born, client)) = slot.as_ref()
        && born.elapsed() < lifetime
    {
        return Ok(client.clone());
    }
    let client = ephemeral_client(search::random_user_agent())?;
    *slot = Some((std::time::Instant::now(), client.clone()));
    Ok(client)
}
