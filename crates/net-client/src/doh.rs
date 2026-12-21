//! DNS over HTTPS: the resolver's question sent with this crate's client to the resolver's pinned addresses.

use crate::compat::Client;
use crate::dns::{Answer, MAX_MESSAGE_BYTES, QUERY_TIMEOUT, Resolver, parse, query};
use crate::{Destination, client, connect, is_global};
use anyhow::{Context, Result, ensure};
use futures_util::future::BoxFuture;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

pub fn over_https(resolver: Resolver, host: String, bind: Option<IpAddr>) -> BoxFuture<'static, Result<Answer>> {
    Box::pin(async move { ask(&resolver, &host, bind).await })
}

fn https_client(resolver: &Resolver, bind: Option<IpAddr>) -> Result<Client> {
    static CLIENTS: OnceLock<Mutex<HashMap<String, Client>>> = OnceLock::new();
    let endpoint = resolver.endpoint().context("this provider has no DNS over HTTPS endpoint")?;
    let servers = resolver.effective_servers();
    ensure!(!servers.is_empty(), "DNS over HTTPS needs bootstrap addresses");
    for server in &servers {
        ensure!(is_global(*server), "{server} is not a public DNS server address");
    }
    let key = format!("{endpoint}|{}|{bind:?}", resolver.server_list());
    let cache = CLIENTS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(client) = cache.get(&key) {
        return Ok(client.clone());
    }
    let options = client::Options {
        connect: connect::Options {
            timeout: Duration::from_secs(6),
            pinned: servers.clone(),
            bind,
            ..Default::default()
        },
        read_timeout: QUERY_TIMEOUT,
        idle_timeout: Duration::from_secs(60),
        max_idle_per_host: 4,
        user_agent: concat!("cascade/", env!("CARGO_PKG_VERSION")).into(),
        decompress: false,
        redirects: 0,
    };
    let client = Client::for_destination(Destination::Public, options, Some(QUERY_TIMEOUT));
    if cache.len() >= 8 {
        cache.clear();
    }
    cache.insert(key, client.clone());
    Ok(client)
}

async fn ask(resolver: &Resolver, host: &str, bind: Option<IpAddr>) -> Result<Answer> {
    let endpoint = resolver.endpoint().context("this provider has no DNS over HTTPS endpoint")?;
    let client = https_client(resolver, bind)?;
    let mut last = None;
    for record in [1u16, 28u16] {
        let question = query(host, record, 0)?;
        let response = client
            .post(endpoint)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(question)
            .send()
            .await
            .with_context(|| format!("the DNS over HTTPS request to {endpoint} failed"));
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                last = Some(error);
                continue;
            }
        };
        if !response.status().is_success() {
            last = Some(anyhow::anyhow!("{endpoint} answered with status {}", response.status()));
            continue;
        }
        let body = match response.bytes().await {
            Ok(body) => body,
            Err(error) => {
                last = Some(anyhow::Error::new(error).context("the DNS over HTTPS answer could not be read"));
                continue;
            }
        };
        ensure!(body.len() <= MAX_MESSAGE_BYTES, "the DNS over HTTPS answer is larger than the safety limit");
        match parse(&body, 0) {
            Ok(answer) => return Ok(answer),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("the DNS over HTTPS resolver returned nothing")))
}
