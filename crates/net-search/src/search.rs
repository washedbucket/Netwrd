//! Web search for the assistant: queries several engines with rotating browser profiles, parses their result pages,
//! merges and ranks the hits, and reports which engines answered.

use super::{Policy, check_url};
use crate::compat::header::{ACCEPT, ACCEPT_LANGUAGE, CONTENT_TYPE};
use crate::compat::{Client, Url};
use anyhow::{Result, bail, ensure};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const MAX_QUERY_CHARS: usize = 400;
const PAGE_LIMIT: usize = 384 * 1024;
const MEMO_TTL: Duration = Duration::from_secs(10 * 60);
const MEMO_ENTRIES: usize = 64;
const MAX_SNIPPET_CHARS: usize = 320;
const GRACE: Duration = Duration::from_millis(1500);

const USER_AGENTS: [&str; 6] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.5; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
];

const LANGUAGES: [&str; 4] = ["en-US,en;q=0.9", "en-US,en;q=0.5", "en-GB,en;q=0.9", "en;q=0.8"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    DuckDuckGo,
    Brave,
    Wikipedia,
}

pub const ENGINES: [Engine; 3] = [Engine::DuckDuckGo, Engine::Brave, Engine::Wikipedia];

impl Engine {
    pub fn name(self) -> &'static str {
        match self {
            Self::DuckDuckGo => "duckduckgo",
            Self::Brave => "brave",
            Self::Wikipedia => "wikipedia",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        ENGINES
            .into_iter()
            .find(|engine| engine.name().eq_ignore_ascii_case(value.trim()))
            .ok_or_else(|| anyhow::anyhow!("unknown search engine {value}"))
    }

    fn url(self, query: &str) -> Result<Url> {
        let mut url = match self {
            Self::DuckDuckGo => Url::parse("https://lite.duckduckgo.com/lite/")?,
            Self::Brave => Url::parse("https://search.brave.com/search")?,
            Self::Wikipedia => Url::parse("https://en.wikipedia.org/w/api.php")?,
        };
        match self {
            Self::DuckDuckGo => {
                url.query_pairs_mut().append_pair("q", query);
            }
            Self::Brave => {
                url.query_pairs_mut().append_pair("q", query).append_pair("source", "web");
            }
            Self::Wikipedia => {
                url.query_pairs_mut()
                    .append_pair("action", "query")
                    .append_pair("list", "search")
                    .append_pair("srsearch", query)
                    .append_pair("srlimit", "6")
                    .append_pair("srprop", "snippet")
                    .append_pair("format", "json");
            }
        }
        Ok(url)
    }

    fn weight(self) -> f32 {
        if self == Self::Wikipedia { 0.5 } else { 1.0 }
    }

    fn parse_results(self, body: &str) -> Vec<Hit> {
        match self {
            Self::DuckDuckGo => parse_duckduckgo(body),
            Self::Brave => parse_brave(body),
            Self::Wikipedia => parse_wikipedia(body),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Profile {
    pub user_agent: &'static str,
    pub accept_language: &'static str,
    pub engines: Vec<Engine>,
}

impl Profile {
    pub fn random(available: &[Engine], count: usize) -> Self {
        let mut engines = available.to_vec();
        for index in (1..engines.len()).rev() {
            engines.swap(index, random_below(index + 1));
        }
        engines.truncate(count.clamp(1, available.len().max(1)));
        Self {
            user_agent: USER_AGENTS[random_below(USER_AGENTS.len())],
            accept_language: LANGUAGES[random_below(LANGUAGES.len())],
            engines,
        }
    }
}

pub fn random_user_agent() -> &'static str {
    USER_AGENTS[random_below(USER_AGENTS.len())]
}

pub fn random_below(bound: usize) -> usize {
    if bound <= 1 {
        return 0;
    }
    let mut bytes = [0u8; 8];
    if extras::random::fill(&mut bytes).is_err() {
        return 0;
    }
    (u64::from_le_bytes(bytes) % bound as u64) as usize
}

#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    pub title: String,
    pub url: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Ranked {
    pub title: String,
    pub url: String,
    pub snippet: String,
    pub engines: Vec<Engine>,
    pub score: f32,
}

#[derive(Debug, Clone, Serialize)]
pub struct EngineReport {
    pub engine: Engine,
    pub results: usize,
    pub received_bytes: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchReport {
    pub query: String,
    pub profile: Profile,
    pub results: Vec<Ranked>,
    pub engines: Vec<EngineReport>,
    pub memoized: bool,
}

struct Memo {
    stored: Instant,
    report: SearchReport,
}

static MEMO: Mutex<Vec<(String, Memo)>> = Mutex::new(Vec::new());

pub fn validate_query(query: &str) -> Result<String> {
    let collapsed = query.split_whitespace().collect::<Vec<_>>().join(" ");
    ensure!(!collapsed.is_empty(), "search query is empty");
    ensure!(collapsed.chars().count() <= MAX_QUERY_CHARS, "search query is longer than {MAX_QUERY_CHARS} characters");
    ensure!(!collapsed.chars().any(char::is_control), "search query contains control characters");
    Ok(collapsed)
}

pub async fn search(policy: &Policy, query: &str, engines: usize, limit: usize) -> Result<SearchReport> {
    let query = validate_query(query)?;
    let memo_key = format!("{engines}\u{1f}{query}");
    if let Some(report) = recall(&memo_key) {
        return Ok(report);
    }
    let permitted: Vec<Engine> = ENGINES
        .into_iter()
        .filter(|engine| {
            engine.url(&query).is_ok_and(|url| check_url(policy, &url, super::Destination::Public).is_ok())
        })
        .collect();
    if permitted.is_empty() {
        bail!(
            "Cascade network policy denies every search engine ({}); allow at least one to search",
            ENGINES.iter().map(|e| e.name()).collect::<Vec<_>>().join(", ")
        );
    }
    let profile = Profile::random(&permitted, engines);
    let client = super::ephemeral_client(profile.user_agent)?;
    let outcomes = gather(&client, policy, &profile, &query).await;
    drop(client);
    let mut reports = Vec::with_capacity(outcomes.len());
    let mut merged: Vec<Ranked> = Vec::new();
    let mut positions: HashMap<String, usize> = HashMap::new();
    for (engine, outcome) in profile.engines.iter().zip(outcomes) {
        match outcome {
            Ok((hits, bytes)) => {
                reports.push(EngineReport { engine: *engine, results: hits.len(), received_bytes: bytes, error: None });
                for (rank, hit) in hits.into_iter().enumerate() {
                    let Ok(canonical) = super::fetch::canonical(&super::privacy::clean_url(&hit.url)) else { continue };
                    if canonical.scheme() != "https" {
                        continue;
                    }
                    let key = identity(&canonical);
                    let weight = engine.weight() / (rank as f32 + 1.0);
                    let hit = Hit { snippet: shorten(&hit.snippet, MAX_SNIPPET_CHARS), ..hit };
                    match positions.get(&key) {
                        Some(index) => {
                            let entry = &mut merged[*index];
                            entry.score += weight;
                            if !entry.engines.contains(engine) {
                                entry.engines.push(*engine);
                            }
                            if entry.snippet.len() < hit.snippet.len() {
                                entry.snippet = hit.snippet;
                            }
                        }
                        None => {
                            positions.insert(key, merged.len());
                            merged.push(Ranked {
                                title: hit.title,
                                url: canonical.to_string(),
                                snippet: hit.snippet,
                                engines: vec![*engine],
                                score: weight,
                            });
                        }
                    }
                }
            }
            Err(error) => reports.push(EngineReport {
                engine: *engine,
                results: 0,
                received_bytes: 0,
                error: Some(format!("{error:#}")),
            }),
        }
    }
    if merged.is_empty() && reports.iter().all(|report| report.error.is_some()) {
        bail!(
            "every search engine failed: {}",
            reports
                .iter()
                .filter_map(|r| r.error.as_deref().map(|e| format!("{}: {e}", r.engine.name())))
                .collect::<Vec<_>>()
                .join("; ")
        );
    }
    merged.sort_by(|a, b| b.score.total_cmp(&a.score));
    merged.truncate(limit.clamp(1, 32));
    let report = SearchReport { query, profile, results: merged, engines: reports, memoized: false };
    remember(memo_key, &report);
    Ok(report)
}

type Outcome = Result<(Vec<Hit>, u64)>;

async fn gather(client: &Client, policy: &Policy, profile: &Profile, query: &str) -> Vec<Outcome> {
    use futures_util::stream::{FuturesUnordered, StreamExt};
    let mut pending: FuturesUnordered<_> = profile
        .engines
        .iter()
        .enumerate()
        .map(|(index, engine)| async move { (index, query_engine(client, policy, profile, *engine, query).await) })
        .collect();
    let mut outcomes: Vec<Option<Outcome>> = std::iter::repeat_with(|| None).take(profile.engines.len()).collect();
    let mut deadline: Option<tokio::time::Instant> = None;
    loop {
        let next = match deadline {
            Some(at) => match tokio::time::timeout_at(at, pending.next()).await {
                Ok(next) => next,
                Err(_) => break,
            },
            None => pending.next().await,
        };
        let Some((index, outcome)) = next else { break };
        if deadline.is_none() && outcome.as_ref().is_ok_and(|(hits, _)| !hits.is_empty()) {
            deadline = Some(tokio::time::Instant::now() + GRACE);
        }
        outcomes[index] = Some(outcome);
    }
    outcomes
        .into_iter()
        .map(|o| {
            o.unwrap_or_else(|| {
                Err(anyhow::anyhow!("skipped: answered later than the others by {} ms", GRACE.as_millis()))
            })
        })
        .collect()
}

fn shorten(text: &str, limit: usize) -> String {
    match text.char_indices().nth(limit) {
        Some((cut, _)) => format!("{}...", &text[..cut]),
        None => text.to_string(),
    }
}

fn identity(url: &Url) -> String {
    let host = url.host_str().unwrap_or("").trim_start_matches("www.").to_ascii_lowercase();
    format!("{host}{}{}", url.path().trim_end_matches('/'), url.query().map(|q| format!("?{q}")).unwrap_or_default())
}

fn recall(key: &str) -> Option<SearchReport> {
    let mut memo = MEMO.lock().unwrap_or_else(|error| error.into_inner());
    memo.retain(|(_, entry)| entry.stored.elapsed() < MEMO_TTL);
    memo.iter().find(|(stored, _)| stored == key).map(|(_, entry)| SearchReport {
        memoized: true,
        engines: Vec::new(),
        ..entry.report.clone()
    })
}

fn remember(key: String, report: &SearchReport) {
    let mut memo = MEMO.lock().unwrap_or_else(|error| error.into_inner());
    memo.retain(|(stored, _)| *stored != key);
    if memo.len() >= MEMO_ENTRIES {
        memo.remove(0);
    }
    memo.push((key, Memo { stored: Instant::now(), report: report.clone() }));
}

async fn query_engine(
    client: &Client,
    policy: &Policy,
    profile: &Profile,
    engine: Engine,
    query: &str,
) -> Result<(Vec<Hit>, u64)> {
    let url = engine.url(query)?;
    check_url(policy, &url, super::Destination::Public)?;
    let accept = if engine == Engine::Wikipedia {
        "application/json"
    } else {
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
    };
    let response =
        client.get(url).header(ACCEPT, accept).header(ACCEPT_LANGUAGE, profile.accept_language).send().await?;
    let status = response.status();
    ensure!(status.is_success(), "{} answered {status}", engine.name());
    let content_type =
        response.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
    ensure!(
        content_type.is_empty() || content_type.contains("html") || content_type.contains("json"),
        "{} answered {content_type}",
        engine.name()
    );
    let body = super::read_limited(response, PAGE_LIMIT).await?;
    let text = String::from_utf8_lossy(&body);
    let hits = engine.parse_results(&text);
    Ok((hits, body.len() as u64))
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<(&'a str, &'a str)> {
    let from = text.find(start)? + start.len();
    let length = text[from..].find(end)?;
    Some((&text[from..from + length], &text[from + length + end.len()..]))
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    for quote in ['"', '\''] {
        let marker = format!("{name}={quote}");
        if let Some(start) = tag.find(&marker) {
            let rest = &tag[start + marker.len()..];
            let end = rest.find(quote)?;
            return Some(super::fetch::html_to_text(&rest[..end]));
        }
    }
    None
}

fn clean(fragment: &str) -> String {
    super::fetch::html_to_text(fragment).split_whitespace().collect::<Vec<_>>().join(" ")
}

fn unwrap_redirect(href: &str) -> Option<String> {
    let absolute = if href.starts_with("//") { format!("https:{href}") } else { href.to_string() };
    let url = Url::parse(&absolute).ok()?;
    if url.host_str().is_some_and(|host| host.ends_with("duckduckgo.com")) && url.path().starts_with("/l/") {
        return url.query_pairs().find(|(name, _)| name == "uddg").map(|(_, value)| value.into_owned());
    }
    Some(absolute)
}

pub fn parse_duckduckgo(body: &str) -> Vec<Hit> {
    let mut hits = Vec::new();
    let mut rest = body;
    while let Some(index) = rest.find("class='result-link'").or_else(|| rest.find("class=\"result-link\"")) {
        let anchor_start = rest[..index].rfind("<a").unwrap_or(index);
        let tag_end = rest[index..].find('>').map(|x| index + x).unwrap_or(rest.len());
        let tag = &rest[anchor_start..tag_end];
        let after = &rest[tag_end.min(rest.len())..];
        let title = after.get(1..).and_then(|x| x.find("</a>").map(|end| clean(&x[..end]))).unwrap_or_default();
        let next = after.find("result-link").unwrap_or(after.len());
        let snippet = after[..next]
            .find("result-snippet")
            .and_then(|s| {
                let block = &after[s..next];
                let open = block.find('>')? + 1;
                let close = block[open..].find("</td>")?;
                Some(clean(&block[open..open + close]))
            })
            .unwrap_or_default();
        if let Some(url) = attribute(tag, "href").and_then(|href| unwrap_redirect(&href))
            && url.starts_with("https://")
        {
            hits.push(Hit { title, url, snippet });
        }
        rest = after;
    }
    hits
}

pub fn parse_brave(body: &str) -> Vec<Hit> {
    let mut hits = Vec::new();
    let blocks: Vec<&str> = body.split("data-type=\"web\"").skip(1).collect();
    for block in blocks {
        let Some((tag, after)) = between(block, "<a ", ">") else { continue };
        let Some(url) = attribute(tag, "href") else { continue };
        if !url.starts_with("https://") {
            continue;
        }
        let title = after
            .find("search-snippet-title")
            .and_then(|i| attribute(&after[i..after.len().min(i + 2048)], "title"))
            .unwrap_or_default();
        let snippet = after
            .find("generic-snippet")
            .and_then(|i| {
                let region = &after[i..];
                let content = region.find("class=\"content")?;
                let open = region[content..].find('>')? + content + 1;
                let close = region[open..].find("</div>")?;
                Some(clean(&region[open..open + close]))
            })
            .unwrap_or_default();
        hits.push(Hit { title, url, snippet });
    }
    hits
}

pub fn parse_wikipedia(body: &str) -> Vec<Hit> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else { return Vec::new() };
    value["query"]["search"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let title = item["title"].as_str()?.to_string();
                    let mut url = Url::parse("https://en.wikipedia.org/wiki/").ok()?;
                    url.path_segments_mut().ok()?.pop().push(&title.replace(' ', "_"));
                    Some(Hit { snippet: clean(item["snippet"].as_str().unwrap_or("")), url: url.to_string(), title })
                })
                .collect()
        })
        .unwrap_or_default()
}
