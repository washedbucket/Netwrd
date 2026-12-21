//! Privacy clean-up of addresses: tracker hosts, and tracking parameters (utm_*, fbclid, gclid and the like) removed
//! from URLs before they are opened or shared.

use url::Url;

const TRACKING_PARAMS: &[&str] = &[
    "fbclid",
    "gclid",
    "gclsrc",
    "dclid",
    "gbraid",
    "wbraid",
    "msclkid",
    "yclid",
    "twclid",
    "ttclid",
    "li_fat_id",
    "igshid",
    "mc_cid",
    "mc_eid",
    "_hsenc",
    "_hsmi",
    "__hssc",
    "__hstc",
    "__hsfp",
    "hsctatracking",
    "mkt_tok",
    "oly_anon_id",
    "oly_enc_id",
    "vero_id",
    "wickedid",
    "rb_clickid",
    "s_cid",
    "ref_src",
    "ref_url",
    "spm",
    "scm",
    "_ga",
    "_gl",
    "trk",
    "trkcampaign",
    "sc_campaign",
    "sc_channel",
    "sc_content",
    "sc_medium",
    "sc_outcome",
    "sc_geo",
    "sc_country",
    "srsltid",
    "epik",
    "si",
    "ncid",
    "cmpid",
    "icid",
    "zanpid",
    "irclickid",
    "cjevent",
    "_openstat",
    "at_medium",
    "at_campaign",
    "pk_campaign",
    "pk_kwd",
    "piwik_campaign",
    "piwik_kwd",
];

const TRACKING_PREFIXES: &[&str] = &["utm_", "ga_", "hmb_", "pk_", "mtm_", "stm_", "vgo_ee"];

const TRACKER_HOSTS: &[&str] = &[
    "doubleclick.net",
    "google-analytics.com",
    "googletagmanager.com",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "analytics.google.com",
    "facebook.net",
    "connect.facebook.net",
    "pixel.facebook.com",
    "ads-twitter.com",
    "analytics.twitter.com",
    "ads.linkedin.com",
    "px.ads.linkedin.com",
    "snap.licdn.com",
    "bat.bing.com",
    "clarity.ms",
    "hotjar.com",
    "hotjar.io",
    "mixpanel.com",
    "segment.io",
    "segment.com",
    "api.segment.io",
    "amplitude.com",
    "api.amplitude.com",
    "fullstory.com",
    "heap.io",
    "heapanalytics.com",
    "newrelic.com",
    "nr-data.net",
    "sentry.io",
    "datadoghq.com",
    "browser-intake-datadoghq.com",
    "branch.io",
    "app-measurement.com",
    "appsflyer.com",
    "adjust.com",
    "kochava.com",
    "scorecardresearch.com",
    "quantserve.com",
    "criteo.com",
    "criteo.net",
    "taboola.com",
    "outbrain.com",
    "adnxs.com",
    "rubiconproject.com",
    "pubmatic.com",
    "openx.net",
    "moatads.com",
    "chartbeat.com",
    "optimizely.com",
    "posthog.com",
    "mouseflow.com",
];

pub fn is_tracker(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    TRACKER_HOSTS.iter().any(|t| host == *t || host.ends_with(&format!(".{t}")))
}

fn tracking(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    TRACKING_PARAMS.contains(&lower.as_str()) || TRACKING_PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn unwrap_redirect(url: &Url) -> Option<Url> {
    let host = url.host_str()?.to_ascii_lowercase();
    let path = url.path();
    let key = match (host.as_str(), path) {
        (h, "/url") if h.starts_with("www.google.") || h.starts_with("google.") => "q",
        (h, "/l/") | (h, "/l") if h.ends_with("duckduckgo.com") => "uddg",
        (h, p) if h.ends_with("bing.com") && p.starts_with("/ck/") => "u",
        ("l.facebook.com" | "lm.facebook.com", "/l.php") => "u",
        ("out.reddit.com", _) => "url",
        (h, "/redirect") if h.ends_with("youtube.com") => "q",
        ("t.umblr.com", "/redirect") => "z",
        (h, "/away") | (h, "/away.php") if h.ends_with("vk.com") => "to",
        _ => return None,
    };
    let raw = url.query_pairs().find(|(k, _)| k == key)?.1.into_owned();
    let raw = if key == "u" && raw.starts_with("a1") { decode_bing(&raw[2..])? } else { raw };
    Url::parse(&raw).ok().filter(|u| matches!(u.scheme(), "https" | "http"))
}

fn decode_bing(encoded: &str) -> Option<String> {
    let mut bits = 0u32;
    let mut count = 0u32;
    let mut out = Vec::with_capacity(encoded.len() * 3 / 4);
    for c in encoded.bytes().filter(|c| *c != b'=') {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    String::from_utf8(out).ok()
}

pub fn clean_url(raw: &str) -> String {
    let Ok(mut url) = Url::parse(raw) else { return raw.to_string() };
    for _ in 0..3 {
        match unwrap_redirect(&url) {
            Some(inner) => url = inner,
            None => break,
        }
    }
    if url.query().is_some() {
        let kept: Vec<(String, String)> =
            url.query_pairs().filter(|(k, _)| !tracking(k)).map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
        if kept.is_empty() {
            url.set_query(None);
        } else {
            url.query_pairs_mut().clear().extend_pairs(kept);
        }
    }
    if url.fragment().is_some_and(|f| f.starts_with(":~:") || f.contains("utm_")) {
        url.set_fragment(None);
    }
    url.to_string()
}
