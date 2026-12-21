//! Fetching web pages for the assistant and the apps: policy-checked requests with size and time budgets, redirects
//! followed one checked hop at a time, isolated cookie jars, and pages turned into readable text.

use super::{Destination, Policy, check_url, client};
use crate::compat::header::{
    CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED, LOCATION,
};
use crate::compat::{StatusCode, Url};
use anyhow::{Context, Result, bail, ensure};
use extras::sha2::{Digest, Sha256};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_REDIRECTS: usize = 5;
const MAX_FRESHNESS: Duration = Duration::from_secs(24 * 60 * 60);
const CACHE_PURPOSE: &str = "web-cache";
const CACHE_LIMIT_BYTES: u64 = 64 << 20;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const TRACKING_PARAMETERS: [&str; 8] = ["fbclid", "gclid", "dclid", "msclkid", "mc_cid", "mc_eid", "igshid", "yclid"];
type Shared = Arc<tokio::sync::OnceCell<std::result::Result<Page, String>>>;

const ACCEPT: &str = "text/html,application/xhtml+xml,text/plain;q=0.9,text/markdown;q=0.9,application/json;q=0.8,application/xml;q=0.5,*/*;q=0.1";

#[derive(Debug, Clone)]
pub struct FetchOptions {
    pub max_bytes: usize,
    pub text_only: bool,
    pub extract_text: bool,
    pub default_freshness: Duration,
    pub honor_server_freshness: bool,
    pub cache: bool,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            max_bytes: 512 * 1024,
            text_only: true,
            extract_text: true,
            default_freshness: Duration::from_secs(10 * 60),
            honor_server_freshness: true,
            cache: true,
        }
    }
}

impl FetchOptions {
    pub fn automation(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            text_only: false,
            extract_text: false,
            default_freshness: Duration::ZERO,
            honor_server_freshness: false,
            cache: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Origin {
    Network,
    Revalidated,
    Fresh,
    Memo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Page {
    pub url: String,
    pub final_url: String,
    pub content_type: String,
    pub text: String,
    pub truncated: bool,
    pub origin: Origin,
    pub received_bytes: u64,
}

#[derive(Debug, Default, Serialize)]
pub struct Usage {
    pub requests: u64,
    pub received_bytes: u64,
    pub served_from_cache: u64,
    pub revalidated: u64,
    pub skipped_non_text: u64,
}

pub struct Budget {
    max_requests: u64,
    max_bytes: u64,
    requests: AtomicU64,
    bytes: AtomicU64,
    cached: AtomicU64,
    revalidated: AtomicU64,
    skipped: AtomicU64,
}

impl Budget {
    pub fn new(max_requests: u64, max_bytes: u64) -> Self {
        Self {
            max_requests,
            max_bytes,
            requests: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            cached: AtomicU64::new(0),
            revalidated: AtomicU64::new(0),
            skipped: AtomicU64::new(0),
        }
    }

    fn claim_request(&self) -> Result<()> {
        let used = self.requests.fetch_add(1, Ordering::SeqCst) + 1;
        if used > self.max_requests {
            self.requests.fetch_sub(1, Ordering::SeqCst);
            bail!("the research budget of {} requests is spent", self.max_requests);
        }
        Ok(())
    }

    fn remaining_bytes(&self) -> u64 {
        self.max_bytes.saturating_sub(self.bytes.load(Ordering::SeqCst))
    }

    fn add_bytes(&self, count: u64) {
        self.bytes.fetch_add(count, Ordering::SeqCst);
    }

    pub fn usage(&self) -> Usage {
        Usage {
            requests: self.requests.load(Ordering::SeqCst),
            received_bytes: self.bytes.load(Ordering::SeqCst),
            served_from_cache: self.cached.load(Ordering::SeqCst),
            revalidated: self.revalidated.load(Ordering::SeqCst),
            skipped_non_text: self.skipped.load(Ordering::SeqCst),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Entry {
    url: String,
    final_url: String,
    content_type: String,
    text: String,
    truncated: bool,
    etag: Option<String>,
    last_modified: Option<String>,
    stored_at: chrono::DateTime<chrono::Utc>,
    fresh_for_seconds: u64,
    max_bytes: usize,
    extracted: bool,
}

pub struct Fetcher {
    workspace: PathBuf,
    policy: Policy,
    destination: Destination,
    options: FetchOptions,
    budget: Arc<Budget>,
    memo: Mutex<HashMap<String, Shared>>,
    isolated: Option<crate::compat::Client>,
}

impl Fetcher {
    pub fn new(workspace: &Path, policy: Policy, options: FetchOptions, budget: Arc<Budget>) -> Self {
        Self {
            workspace: workspace.to_path_buf(),
            policy,
            destination: Destination::Public,
            options,
            budget,
            memo: Mutex::new(HashMap::new()),
            isolated: None,
        }
    }

    pub fn isolated(mut self, client: crate::compat::Client) -> Self {
        if self.destination == Destination::Public {
            self.isolated = Some(client);
        }
        self
    }

    pub fn local(workspace: &Path, options: FetchOptions, budget: Arc<Budget>) -> Self {
        Self { destination: Destination::Loopback, ..Self::new(workspace, Policy::default(), options, budget) }
    }

    pub fn budget(&self) -> &Budget {
        &self.budget
    }

    pub async fn get_many(&self, urls: &[String], concurrency: usize) -> Vec<Result<Page>> {
        let mut pending: Vec<std::pin::Pin<Box<dyn std::future::Future<Output = Result<Page>> + Send + '_>>> =
            Vec::with_capacity(urls.len());
        for url in urls {
            pending.push(Box::pin(self.get(url)));
        }
        futures_util::stream::iter(pending).buffered(concurrency.clamp(1, 16)).collect().await
    }

    pub async fn get(&self, raw: &str) -> Result<Page> {
        let url = canonical(raw)?;
        let key = url.to_string();
        let cell = self.memo.lock().unwrap_or_else(|error| error.into_inner()).entry(key).or_default().clone();
        let mut performed = false;
        let outcome = cell
            .get_or_init(|| {
                performed = true;
                async { self.fetch(url).await.map_err(|error| format!("{error:#}")) }
            })
            .await;
        match outcome {
            Ok(page) if performed => Ok(page.clone()),
            Ok(page) => Ok(Page { origin: Origin::Memo, received_bytes: 0, ..page.clone() }),
            Err(message) => bail!("{message}"),
        }
    }

    fn entry_path(&self, key: &str) -> PathBuf {
        let digest = Sha256::digest(key.as_bytes());
        cache_dir(&self.workspace).join(format!("{digest:x}.page"))
    }

    fn entry_id(key: &str) -> String {
        format!("{:x}", Sha256::digest(key.as_bytes()))
    }

    fn load_entry(&self, key: &str) -> Option<Entry> {
        if !self.options.cache {
            return None;
        }
        let path = self.entry_path(key);
        let sealed = extras::vault::read_bounded(
            &path,
            (self.options.max_bytes as u64).saturating_mul(4).saturating_add(64 * 1024),
        )
        .ok()?;
        let master = extras::vault::master_key(&self.workspace).ok()?;
        let plaintext = extras::vault::open(&master, CACHE_PURPOSE, &Self::entry_id(key), &sealed).ok()?;
        let mut entry: Entry = serde_json::from_slice(&plaintext).ok()?;
        if entry.url != key || entry.max_bytes < self.options.max_bytes || entry.extracted != self.options.extract_text
        {
            return None;
        }
        if entry.text.len() > self.options.max_bytes {
            let mut cut = self.options.max_bytes;
            while !entry.text.is_char_boundary(cut) {
                cut -= 1;
            }
            entry.text.truncate(cut);
            entry.truncated = true;
        }
        Some(entry)
    }

    fn store_entry(&self, key: &str, entry: &Entry) -> Result<()> {
        let master = extras::vault::master_key(&self.workspace)?;
        let plaintext = extras::zeroize::Zeroizing::new(serde_json::to_vec(entry)?);
        let sealed = extras::vault::seal(&master, CACHE_PURPOSE, &Self::entry_id(key), &plaintext)?;
        extras::fs::write_atomic(&self.entry_path(key), &sealed)?;
        prune_cache(&cache_dir(&self.workspace), CACHE_LIMIT_BYTES)
    }

    fn page_from(entry: &Entry, origin: Origin, received_bytes: u64) -> Page {
        Page {
            url: entry.url.clone(),
            final_url: entry.final_url.clone(),
            content_type: entry.content_type.clone(),
            text: entry.text.clone(),
            truncated: entry.truncated,
            origin,
            received_bytes,
        }
    }

    async fn fetch(&self, url: Url) -> Result<Page> {
        let key = url.to_string();
        let cached = self.load_entry(&key);
        if let Some(entry) = &cached {
            let age = chrono::Utc::now().signed_duration_since(entry.stored_at).num_seconds().max(0) as u64;
            if age < entry.fresh_for_seconds {
                self.budget.cached.fetch_add(1, Ordering::SeqCst);
                return Ok(Self::page_from(entry, Origin::Fresh, 0));
            }
        }
        check_url(&self.policy, &url, self.destination)?;
        self.budget.claim_request()?;
        let mut current = url.clone();
        let mut hops = 0usize;
        let response = loop {
            check_url(&self.policy, &current, self.destination)?;
            let transport = self.isolated.as_ref().unwrap_or_else(|| client(self.destination));
            let mut request = transport.get(current.clone()).timeout(REQUEST_TIMEOUT).header("accept", ACCEPT);
            if hops == 0
                && let Some(entry) = &cached
            {
                if let Some(etag) = &entry.etag {
                    request = request.header(IF_NONE_MATCH, etag);
                }
                if let Some(modified) = &entry.last_modified {
                    request = request.header(IF_MODIFIED_SINCE, modified);
                }
            }
            let response = request.send().await?;
            if !response.status().is_redirection() || response.status() == StatusCode::NOT_MODIFIED {
                break response;
            }
            hops += 1;
            ensure!(hops <= MAX_REDIRECTS, "{url} redirected more than {MAX_REDIRECTS} times");
            let location = response
                .headers()
                .get(LOCATION)
                .and_then(|value| value.to_str().ok())
                .context("redirect response has no location")?;
            let next = current.join(location).with_context(|| format!("invalid redirect target {location}"))?;
            ensure!(
                next.scheme() == current.scheme(),
                "redirect from {current} to {next} changes the scheme and was not followed"
            );
            ensure!(
                same_site(&current, &next),
                "redirect from {current} to {next} changes the host and was not followed; request {next} explicitly if it is wanted"
            );
            current = next;
        };

        if response.status() == StatusCode::NOT_MODIFIED {
            let mut entry = cached.context("server answered 304 to a request that carried no validator")?;
            entry.stored_at = chrono::Utc::now();
            entry.fresh_for_seconds = self.freshness(&response).as_secs();
            let _ = self.store_entry(&key, &entry);
            self.budget.revalidated.fetch_add(1, Ordering::SeqCst);
            return Ok(Self::page_from(&entry, Origin::Revalidated, 0));
        }
        let response = super::ensure_success(response).await?;
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if self.options.text_only && !textual(&content_type) {
            self.budget.skipped.fetch_add(1, Ordering::SeqCst);
            bail!(
                "{current} serves {} and was skipped before its body was downloaded",
                if content_type.is_empty() { "an undeclared type" } else { content_type.as_str() }
            );
        }
        let etag = header(&response, ETAG);
        let last_modified = header(&response, LAST_MODIFIED);
        let no_store = header(&response, CACHE_CONTROL)
            .is_some_and(|value| value.to_ascii_lowercase().split(',').any(|part| part.trim() == "no-store"));
        let freshness = self.freshness(&response);
        let limit = (self.options.max_bytes as u64).min(self.budget.remaining_bytes());
        ensure!(limit > 0, "the research budget of {} bytes is spent", self.budget.max_bytes);
        let (body, truncated) = read_prefix(response, limit as usize).await?;
        self.budget.add_bytes(body.len() as u64);
        let received = body.len() as u64;
        let decoded = String::from_utf8_lossy(&body).into_owned();
        let extracted = self.options.extract_text && is_html(&content_type, &decoded);
        let text = if extracted { html_to_text(&decoded) } else { decoded };
        let entry = Entry {
            url: key.clone(),
            final_url: current.to_string(),
            content_type,
            text,
            truncated,
            etag,
            last_modified,
            stored_at: chrono::Utc::now(),
            fresh_for_seconds: freshness.as_secs(),
            max_bytes: self.options.max_bytes,
            extracted: self.options.extract_text,
        };
        if self.options.cache
            && !no_store
            && (entry.etag.is_some() || entry.last_modified.is_some() || entry.fresh_for_seconds > 0)
        {
            let _ = self.store_entry(&key, &entry);
        }
        Ok(Self::page_from(&entry, Origin::Network, received))
    }

    fn freshness(&self, response: &crate::compat::Response) -> Duration {
        if !self.options.honor_server_freshness {
            return Duration::ZERO;
        }
        let control = header(response, CACHE_CONTROL).unwrap_or_default().to_ascii_lowercase();
        let mut declared = None;
        for part in control.split(',').map(str::trim) {
            if part == "no-cache" || part == "no-store" {
                return Duration::ZERO;
            }
            if let Some(seconds) =
                part.strip_prefix("max-age=").and_then(|value| value.trim_matches('"').parse::<u64>().ok())
            {
                declared = Some(Duration::from_secs(seconds));
            }
        }
        declared.unwrap_or(self.options.default_freshness).min(MAX_FRESHNESS)
    }
}

fn header(response: &crate::compat::Response, name: crate::compat::header::HeaderName) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 512)
        .map(str::to_string)
}

fn cache_dir(workspace: &Path) -> PathBuf {
    workspace.join(".cascade").join("cache").join("web")
}

fn prune_cache(directory: &Path, limit: u64) -> Result<()> {
    let mut files = Vec::new();
    let mut total = 0u64;
    for entry in std::fs::read_dir(directory)?.flatten() {
        let path = entry.path();
        if path.extension().and_then(|x| x.to_str()) != Some("page") {
            continue;
        }
        let Ok(metadata) = entry.metadata() else { continue };
        total = total.saturating_add(metadata.len());
        files.push((metadata.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH), metadata.len(), path));
    }
    if total <= limit {
        return Ok(());
    }
    files.sort_by_key(|(modified, _, _)| *modified);
    for (_, length, path) in files {
        if total <= limit {
            break;
        }
        if std::fs::remove_file(&path).is_ok() {
            total = total.saturating_sub(length);
        }
    }
    Ok(())
}

pub fn canonical(raw: &str) -> Result<Url> {
    let mut url = Url::parse(raw.trim()).with_context(|| format!("invalid URL {raw}"))?;
    url.set_fragment(None);
    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(name, _)| {
            let name = name.to_ascii_lowercase();
            !name.starts_with("utm_") && !TRACKING_PARAMETERS.contains(&name.as_str())
        })
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    if url.query().is_some() {
        if kept.is_empty() {
            url.set_query(None);
        } else {
            url.query_pairs_mut().clear().extend_pairs(kept);
        }
    }
    Ok(url)
}

fn same_site(from: &Url, to: &Url) -> bool {
    let strip = |url: &Url| {
        url.host_str()
            .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
            .map(|host| host.strip_prefix("www.").map(str::to_string).unwrap_or(host))
    };
    from.port_or_known_default() == to.port_or_known_default() && strip(from).is_some() && strip(from) == strip(to)
}

pub fn textual(content_type: &str) -> bool {
    let essence = content_type.split(';').next().unwrap_or("").trim();
    essence.is_empty()
        || essence.starts_with("text/")
        || matches!(
            essence,
            "application/json"
                | "application/xhtml+xml"
                | "application/xml"
                | "application/rss+xml"
                | "application/atom+xml"
                | "application/ld+json"
        )
        || essence.ends_with("+json")
}

fn is_html(content_type: &str, body: &str) -> bool {
    let essence = content_type.split(';').next().unwrap_or("").trim();
    if essence == "text/html" || essence == "application/xhtml+xml" {
        return true;
    }
    essence.is_empty() && body.trim_start().get(..15).is_some_and(|start| start.eq_ignore_ascii_case("<!doctype html>"))
}

async fn read_prefix(response: crate::compat::Response, limit: usize) -> Result<(Vec<u8>, bool)> {
    let mut body = Vec::with_capacity(limit.min(256 * 1024));
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        let room = limit - body.len();
        if chunk.len() >= room {
            body.extend_from_slice(&chunk[..room]);
            let truncated = chunk.len() > room || stream.next().await.is_some();
            return Ok((body, truncated));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((body, false))
}

pub fn html_to_text(html: &str) -> String {
    const SKIPPED: [&str; 7] = ["script", "style", "noscript", "svg", "template", "iframe", "canvas"];
    const BLOCKS: [&str; 22] = [
        "p",
        "div",
        "br",
        "li",
        "ul",
        "ol",
        "tr",
        "td",
        "th",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "section",
        "article",
        "header",
        "footer",
        "pre",
        "blockquote",
        "title",
    ];
    let mut out = String::with_capacity(html.len() / 3);
    let mut rest = html;
    let mut skipping: Option<&str> = None;
    while let Some(open) = rest.find('<') {
        if skipping.is_none() {
            push_text(&mut out, &rest[..open]);
        }
        let after = &rest[open + 1..];
        if after.starts_with("!--") {
            rest = after.find("-->").map(|end| &after[end + 3..]).unwrap_or("");
            continue;
        }
        let Some(close) = after.find('>') else {
            rest = "";
            break;
        };
        let tag = &after[..close];
        rest = &after[close + 1..];
        let closing = tag.starts_with('/');
        let bare = tag.trim_start_matches('/');
        let name_len = bare.bytes().take_while(u8::is_ascii_alphanumeric).count();
        let mut lowered = [0u8; 16];
        let name = if name_len <= lowered.len() {
            lowered[..name_len].copy_from_slice(&bare.as_bytes()[..name_len]);
            lowered[..name_len].make_ascii_lowercase();
            std::str::from_utf8(&lowered[..name_len]).unwrap_or("")
        } else {
            ""
        };
        if let Some(active) = skipping {
            if closing && name == active {
                skipping = None;
            }
            continue;
        }
        if !closing
            && !tag.ends_with('/')
            && let Some(skipped) = SKIPPED.iter().find(|x| **x == name)
        {
            skipping = Some(skipped);
            continue;
        }
        if BLOCKS.contains(&name) && !out.ends_with('\n') {
            while out.ends_with(' ') {
                out.pop();
            }
            out.push('\n');
        }
    }
    if skipping.is_none() {
        push_text(&mut out, rest);
    }
    let mut collapsed = String::with_capacity(out.len());
    let mut blank = 0usize;
    for line in out.lines().map(str::trim) {
        if line.is_empty() {
            blank += 1;
            continue;
        }
        if !collapsed.is_empty() {
            collapsed.push_str(if blank > 0 { "\n\n" } else { "\n" });
        }
        collapsed.push_str(line);
        blank = 0;
    }
    collapsed
}

fn push_text(out: &mut String, raw: &str) {
    let mut last_space = out.ends_with(' ') || out.ends_with('\n') || out.is_empty();
    let decoded = decode_entities(raw);
    for character in decoded.chars() {
        if character.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(character);
            last_space = false;
        }
    }
}

fn decode_entities(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let end = after.find(';').filter(|end| *end <= 10);
        let decoded = end.and_then(|end| {
            let name = &after[..end];
            let character = match name {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" | "#39" => Some('\''),
                "nbsp" => Some(' '),
                _ => name
                    .strip_prefix("#x")
                    .or_else(|| name.strip_prefix("#X"))
                    .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                    .or_else(|| name.strip_prefix('#').and_then(|digits| digits.parse::<u32>().ok()))
                    .and_then(char::from_u32),
            };
            character.map(|character| (character, end))
        });
        match decoded {
            Some((character, end)) => {
                out.push(character);
                rest = &after[end + 1..];
            }
            None => {
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}
