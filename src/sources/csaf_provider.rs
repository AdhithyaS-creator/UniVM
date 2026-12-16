//! A vendor that publishes advisories as a CSAF provider.
//!
//! Discovery follows the CSAF standard:
//!
//! 1. Fetch the provider's `provider-metadata.json` (or, for publishers
//!    that only offer a directory, start from the directory directly).
//! 2. It lists one or more *distributions*:
//!    - a **ROLIE feed** (a JSON index with one entry per advisory and its
//!      last-updated time), used by Siemens, or
//!    - a **directory** containing `changes.csv` (one line per advisory:
//!      path and last-updated time, newest first), used by Cisco and CISA.
//! 3. Pick advisories updated within the last N days and fetch them.
//! 4. Parse each document with [`crate::csaf::parse`].
//!
//! Only TLP:WHITE / TLP:CLEAR (public) feeds are used. Document URLs must be
//! HTTPS and on the same host as the provider metadata, so a tampered or
//! malformed feed can't point UniVM at arbitrary servers.

use super::Source;
use crate::csaf;
use crate::model::Advisory;
use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use futures::{StreamExt, stream};
use reqwest::Url;
use serde::Deserialize;

/// How many documents to download at the same time from one provider.
const CONCURRENCY: usize = 4;

/// Where a provider's advisory list starts.
pub enum Discovery {
    /// A CSAF `provider-metadata.json` listing ROLIE feeds and/or directories.
    Metadata(&'static str),
    /// A CSAF directory with `changes.csv` (trailing slash required).
    Directory(&'static str),
    /// An RSS feed whose items link to CSAF documents (`csaf:link`), as
    /// Fortinet publishes them.
    Rss(&'static str),
}

pub struct CsafProvider {
    pub name: &'static str,
    /// Fixed vendor name for vendor PSIRTs; `None` for coordinators that
    /// publish for many vendors (the vendor is read from each document).
    pub vendor: Option<&'static str>,
    pub discovery: Discovery,
    pub lookback_days: i64,
    pub max_documents: usize,
}

impl CsafProvider {
    pub fn siemens(lookback_days: i64) -> Self {
        Self {
            name: "siemens",
            vendor: Some("Siemens"),
            discovery: Discovery::Metadata(
                "https://cert-portal.siemens.com/productcert/csaf/provider-metadata.json",
            ),
            lookback_days,
            max_documents: 50,
        }
    }

    pub fn cisco(lookback_days: i64) -> Self {
        Self {
            name: "cisco",
            vendor: Some("Cisco"),
            discovery: Discovery::Metadata(
                "https://www.cisco.com/.well-known/csaf/provider-metadata.json",
            ),
            lookback_days,
            max_documents: 50,
        }
    }

    /// Schneider Electric CPCERT (CSAF directory via provider metadata).
    pub fn schneider(lookback_days: i64) -> Self {
        Self {
            name: "schneider",
            vendor: Some("Schneider Electric"),
            discovery: Discovery::Metadata(
                "https://www.se.com/.well-known/csaf/provider-metadata.json",
            ),
            lookback_days,
            max_documents: 50,
        }
    }

    /// Fortinet PSIRT: an RSS feed of advisories, each linking to a CSAF
    /// document.
    pub fn fortinet(lookback_days: i64) -> Self {
        Self {
            name: "fortinet",
            vendor: Some("Fortinet"),
            discovery: Discovery::Rss("https://filestore.fortinet.com/fortiguard/rss/ir.xml"),
            lookback_days,
            max_documents: 50,
        }
    }

    /// CISA's ICS advisories: industrial control system and medical device
    /// advisories for many OT vendors (Schneider Electric, Rockwell
    /// Automation, ABB, Hitachi Energy, Mitsubishi Electric, …), published
    /// as CSAF in the `cisagov/CSAF` repository and updated daily.
    pub fn cisa_ics(lookback_days: i64) -> Self {
        Self {
            name: "cisa-ics",
            vendor: None,
            discovery: Discovery::Directory(
                "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/",
            ),
            lookback_days,
            max_documents: 150,
        }
    }
}

#[async_trait]
impl Source for CsafProvider {
    fn name(&self) -> &'static str {
        self.name
    }

    async fn fetch(&self, client: &reqwest::Client) -> Result<Vec<Advisory>> {
        // Collect (document URL, last updated) from every public distribution.
        let mut listed = Vec::new();
        let (base, distributions) = match self.discovery {
            Discovery::Metadata(url) => {
                let base = Url::parse(url)?;
                let metadata: ProviderMetadata = get_json(client, base.as_str()).await?;
                (base, metadata.distributions)
            }
            Discovery::Directory(url) => (
                Url::parse(url)?,
                vec![Distribution {
                    directory_url: Some(url.to_string()),
                    rolie: None,
                }],
            ),
            Discovery::Rss(url) => {
                let base = Url::parse(url)?;
                let text = get_text(client, base.as_str()).await?;
                listed.extend(parse_rss_csaf_links(&text, &base)?);
                (base, Vec::new())
            }
        };
        for dist in &distributions {
            if let Some(rolie) = &dist.rolie {
                for feed in rolie.feeds.iter().filter(|f| is_public(&f.tlp_label)) {
                    let text = get_text(client, &feed.url).await?;
                    listed.extend(parse_rolie_feed(&text, &base)?);
                }
            }
            if let Some(dir) = &dist.directory_url {
                let dir = Url::parse(dir)?;
                let changes = dir.join("changes.csv")?;
                let text = get_text(client, changes.as_str()).await?;
                listed.extend(parse_changes_csv(&text, &dir, &base)?);
            }
        }
        if listed.is_empty() {
            // A provider that suddenly lists nothing has probably changed its
            // layout. Fail loudly instead of reporting "no advisories".
            bail!("{}: no advisories listed in any distribution", self.name);
        }

        let recent = select_recent(listed, Utc::now(), self.lookback_days, self.max_documents);
        tracing::info!(
            source = self.name,
            documents = recent.len(),
            days = self.lookback_days,
            "downloading recent advisories"
        );

        let results: Vec<Result<Vec<Advisory>>> = stream::iter(recent)
            .map(|(url, _)| async move {
                let text = get_text(client, url.as_str()).await?;
                csaf::parse(&text, self.name, self.vendor).with_context(|| format!("parsing {url}"))
            })
            .buffer_unordered(CONCURRENCY)
            .collect()
            .await;

        let mut out = Vec::new();
        for r in results {
            match r {
                Ok(mut advisories) => out.append(&mut advisories),
                // One malformed document must not drop the rest.
                Err(e) => {
                    tracing::warn!(source = self.name, error = %format!("{e:#}"), "skipping document")
                }
            }
        }
        Ok(out)
    }
}

// --- HTTP helpers ------------------------------------------------------------

use crate::http::get_text;

async fn get_json<T: for<'de> Deserialize<'de>>(client: &reqwest::Client, url: &str) -> Result<T> {
    let text = get_text(client, url).await?;
    serde_json::from_str(&text).with_context(|| format!("{url} is not in the expected format"))
}

// --- Provider metadata ---------------------------------------------------------

#[derive(Deserialize)]
struct ProviderMetadata {
    #[serde(default)]
    distributions: Vec<Distribution>,
}

#[derive(Deserialize)]
struct Distribution {
    directory_url: Option<String>,
    rolie: Option<Rolie>,
}

#[derive(Deserialize)]
struct Rolie {
    #[serde(default)]
    feeds: Vec<FeedRef>,
}

#[derive(Deserialize)]
struct FeedRef {
    tlp_label: String,
    url: String,
}

/// TLP:WHITE (CSAF 2.0) and TLP:CLEAR (CSAF 2.1) mean "public".
fn is_public(tlp: &str) -> bool {
    matches!(tlp.to_ascii_uppercase().as_str(), "WHITE" | "CLEAR")
}

/// A document URL is accepted only if it is HTTPS and on the provider's host.
fn allowed(url: &Url, provider: &Url) -> bool {
    url.scheme() == "https" && url.host_str().is_some() && url.host_str() == provider.host_str()
}

// --- ROLIE feed ----------------------------------------------------------------

#[derive(Deserialize)]
struct RolieDoc {
    feed: RolieFeed,
}

#[derive(Deserialize)]
struct RolieFeed {
    #[serde(default)]
    entry: Vec<RolieEntry>,
}

#[derive(Deserialize)]
struct RolieEntry {
    updated: String,
    #[serde(default)]
    link: Vec<RolieLink>,
    content: Option<RolieContent>,
}

#[derive(Deserialize)]
struct RolieLink {
    rel: String,
    href: String,
}

#[derive(Deserialize)]
struct RolieContent {
    src: String,
}

/// List (document URL, last updated) from a ROLIE feed.
pub fn parse_rolie_feed(json: &str, provider: &Url) -> Result<Vec<(Url, DateTime<Utc>)>> {
    let doc: RolieDoc =
        serde_json::from_str(json).context("ROLIE feed is not in the expected format")?;
    let mut out = Vec::new();
    for e in doc.feed.entry {
        let href = e
            .content
            .map(|c| c.src)
            .or_else(|| e.link.into_iter().find(|l| l.rel == "self").map(|l| l.href));
        let (Some(href), Ok(updated)) = (href, DateTime::parse_from_rfc3339(&e.updated)) else {
            tracing::warn!("skipping ROLIE entry without a usable link or date");
            continue;
        };
        match Url::parse(&href) {
            Ok(u) if allowed(&u, provider) => out.push((u, updated.with_timezone(&Utc))),
            _ => tracing::warn!(%href, "skipping document URL outside the provider's host"),
        }
    }
    Ok(out)
}

// --- RSS with CSAF links --------------------------------------------------------

const CSAF_RSS_NS: &str = "https://fortiguard.fortinet.com/rss/ns/csaf";

/// List (CSAF document URL, published) from an RSS feed whose items carry a
/// `csaf:link` element.
pub fn parse_rss_csaf_links(xml: &str, provider: &Url) -> Result<Vec<(Url, DateTime<Utc>)>> {
    let doc = roxmltree::Document::parse(xml).context("RSS feed is not valid XML")?;
    let mut out = Vec::new();
    for item in doc.descendants().filter(|n| n.has_tag_name("item")) {
        let link = item
            .children()
            .find(|c| {
                c.tag_name().name() == "link" && c.tag_name().namespace() == Some(CSAF_RSS_NS)
            })
            .and_then(|c| c.text());
        let date = item
            .children()
            .find(|c| c.has_tag_name("pubDate"))
            .and_then(|c| c.text())
            .and_then(|d| DateTime::parse_from_rfc2822(d.trim()).ok());
        let (Some(link), Some(date)) = (link, date) else {
            tracing::warn!("skipping RSS item without a CSAF link or date");
            continue;
        };
        match Url::parse(link.trim()) {
            Ok(u) if allowed(&u, provider) => out.push((u, date.with_timezone(&Utc))),
            _ => tracing::warn!(link, "skipping CSAF link outside the provider's host"),
        }
    }
    Ok(out)
}

// --- changes.csv ---------------------------------------------------------------

/// List (document URL, last updated) from a directory's `changes.csv`.
///
/// Each line is `"relative/path.json","2024-01-01T00:00:00Z"`.
pub fn parse_changes_csv(
    text: &str,
    dir: &Url,
    provider: &Url,
) -> Result<Vec<(Url, DateTime<Utc>)>> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut parts = line.splitn(2, ',').map(|p| p.trim().trim_matches('"'));
        let (Some(path), Some(ts)) = (parts.next(), parts.next()) else {
            tracing::warn!(line, "skipping malformed changes.csv line");
            continue;
        };
        let Ok(updated) = DateTime::parse_from_rfc3339(ts) else {
            tracing::warn!(line, "skipping changes.csv line with a bad date");
            continue;
        };
        // Paths are relative; reject absolute URLs and "../" escapes by
        // checking the joined result stays under the directory.
        match dir.join(path) {
            Ok(u) if allowed(&u, provider) && u.as_str().starts_with(dir.as_str()) => {
                out.push((u, updated.with_timezone(&Utc)))
            }
            _ => tracing::warn!(path, "skipping path outside the provider's directory"),
        }
    }
    Ok(out)
}

/// Keep documents updated within the last `days`, newest first, at most `max`.
pub fn select_recent(
    mut docs: Vec<(Url, DateTime<Utc>)>,
    now: DateTime<Utc>,
    days: i64,
    max: usize,
) -> Vec<(Url, DateTime<Utc>)> {
    let cutoff = now - Duration::days(days);
    docs.retain(|(_, t)| *t >= cutoff);
    docs.sort_by_key(|(_, t)| std::cmp::Reverse(*t));
    // The same document can appear in several distributions; keep the newest.
    let mut seen = std::collections::HashSet::new();
    docs.retain(|(u, _)| seen.insert(u.clone()));
    docs.truncate(max);
    docs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn rolie_feed_example() {
        let feed = include_str!("../../tests/fixtures/rolie_feed.json");
        let docs = parse_rolie_feed(
            feed,
            &url("https://psirt.domain.tld/.well-known/csaf/provider-metadata.json"),
        )
        .unwrap();
        assert_eq!(docs.len(), 1);
        assert_eq!(
            docs[0].0.as_str(),
            "https://psirt.domain.tld/advisories/csaf/2020/2020-ESA-001.json"
        );
    }

    #[test]
    fn rolie_rejects_foreign_hosts() {
        let feed = include_str!("../../tests/fixtures/rolie_feed.json");
        let docs =
            parse_rolie_feed(feed, &url("https://another.example/provider-metadata.json")).unwrap();
        assert!(docs.is_empty());
    }

    #[test]
    fn changes_csv() {
        let dir = url("https://www.example.com/.well-known/csaf/");
        let provider = url("https://www.example.com/.well-known/csaf/provider-metadata.json");
        let csv = r#"
"2024/a.json","2024-05-02T10:00:00Z"
"2024/b.json","2024-05-01T10:00:00+02:00"
not a valid line
"2024/c.json","yesterday"
"https://evil.example/x.json","2024-05-01T10:00:00Z"
"../../secret.json","2024-05-01T10:00:00Z"
"#;
        let docs = parse_changes_csv(csv, &dir, &provider).unwrap();
        let urls: Vec<_> = docs.iter().map(|(u, _)| u.as_str()).collect();
        assert_eq!(
            urls,
            vec![
                "https://www.example.com/.well-known/csaf/2024/a.json",
                "https://www.example.com/.well-known/csaf/2024/b.json"
            ]
        );
    }

    #[test]
    fn recent_selection() {
        let now = DateTime::parse_from_rfc3339("2026-01-31T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let at = |d: &str| DateTime::parse_from_rfc3339(d).unwrap().with_timezone(&Utc);
        let docs = vec![
            (url("https://x/old.json"), at("2025-12-01T00:00:00Z")),
            (url("https://x/a.json"), at("2026-01-10T00:00:00Z")),
            (url("https://x/b.json"), at("2026-01-30T00:00:00Z")),
            (url("https://x/c.json"), at("2026-01-20T00:00:00Z")),
        ];
        let picked: Vec<_> = select_recent(docs, now, 30, 2)
            .into_iter()
            .map(|(u, _)| u.path().to_string())
            .collect();
        assert_eq!(picked, vec!["/b.json", "/c.json"]);
    }

    #[test]
    fn fortinet_rss_links() {
        let xml = include_str!("../../tests/fixtures/fortinet-rss.xml");
        let base = url("https://filestore.fortinet.com/fortiguard/rss/ir.xml");
        let docs = parse_rss_csaf_links(xml, &base).unwrap();
        assert_eq!(docs.len(), 50);
        assert!(
            docs.iter()
                .all(|(u, _)| u.host_str() == Some("filestore.fortinet.com")
                    && u.path().ends_with(".json"))
        );
        // Links on another host are refused.
        assert!(
            parse_rss_csaf_links(xml, &url("https://elsewhere.example/feed.xml"))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn tlp_labels() {
        assert!(is_public("WHITE"));
        assert!(is_public("clear"));
        assert!(!is_public("AMBER"));
    }
}
