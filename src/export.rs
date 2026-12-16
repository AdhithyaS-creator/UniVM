//! Static site export: the data behind the public dashboard and RSS feed.
//!
//! `univm export` writes into a directory that GitHub Pages serves:
//!
//! - `findings.json`: every finding in a compact form, for the dashboard
//!   (`site/index.html`), which filters and sorts it in the browser.
//! - `feed.xml`: RSS 2.0 feed of the most recent actionable findings.
//!
//! The dashboard and feed contain third-party text. The JSON is rendered by
//! the dashboard with `textContent` (never as HTML); the RSS feed escapes all
//! text as XML.

use crate::assets::{Confidence, Inventory, Match, VersionStatus};
use crate::enrich::is_cve_id;
use crate::findings::Finding;
use chrono::{DateTime, Utc};
use serde::Serialize;

/// Items in the RSS feed.
pub const FEED_ITEMS: usize = 50;

#[derive(Serialize)]
pub struct SiteData<'a> {
    pub generated_at: DateTime<Utc>,
    pub total: usize,
    pub actionable: usize,
    pub exploited: usize,
    pub sources: Vec<&'static str>,
    /// Present when exported with an asset inventory.
    pub inventory: Option<InventorySummary>,
    pub findings: Vec<Row<'a>>,
}

#[derive(Serialize)]
pub struct InventorySummary {
    pub organisation: String,
    pub assets: Vec<AssetSummary>,
}

#[derive(Serialize)]
pub struct AssetSummary {
    pub name: String,
    pub vendor: String,
    pub product: String,
    pub version: Option<String>,
    pub location: Option<String>,
    pub criticality: Option<String>,
    /// Findings matched to this asset, and how many need attention / are exploited.
    pub findings: usize,
    pub actionable: usize,
    pub exploited: usize,
}

/// One asset a finding affects.
#[derive(Serialize)]
pub struct AssetHit {
    pub name: String,
    pub confidence: Confidence,
    pub version: VersionStatus,
    pub product: String,
}

/// One finding, trimmed to what the dashboard shows.
#[derive(Serialize)]
pub struct Row<'a> {
    pub cve: &'a str,
    pub vendors: &'a [String],
    pub product: &'a str,
    pub title: &'a str,
    pub severity: Option<String>,
    pub cvss: Option<f32>,
    pub score_source: Option<&'a str>,
    pub epss: Option<f32>,
    pub exploited: bool,
    pub actionable: bool,
    pub published: Option<String>,
    pub first_seen: String,
    pub fix: Option<String>,
    pub url: Option<String>,
    pub sources: &'a [String],
    pub advisories: &'a [String],
    pub assets: Vec<AssetHit>,
}

pub fn site_data<'a>(
    findings: &'a [Finding],
    sources: Vec<&'static str>,
    inventory: Option<(&Inventory, &[Match])>,
    now: DateTime<Utc>,
) -> SiteData<'a> {
    let hits_for = |key: &str| -> Vec<AssetHit> {
        inventory
            .map(|(_, ms)| {
                ms.iter()
                    .filter(|m| m.finding == key)
                    .map(|m| AssetHit {
                        name: m.asset.clone(),
                        confidence: m.confidence,
                        version: m.version,
                        product: m.product.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let summary = inventory.map(|(inv, ms)| InventorySummary {
        organisation: inv.organisation.name.clone(),
        assets: inv
            .assets
            .iter()
            .map(|a| {
                let mine: Vec<&Finding> = ms
                    .iter()
                    .filter(|m| m.asset == a.name)
                    .filter_map(|m| findings.iter().find(|f| f.key == m.finding))
                    .collect();
                AssetSummary {
                    name: a.name.clone(),
                    vendor: a.vendor.clone(),
                    product: a.product.clone(),
                    version: a.version.clone(),
                    location: a.location.clone(),
                    criticality: a.criticality.clone(),
                    findings: mine.len(),
                    actionable: mine.iter().filter(|f| f.is_actionable()).count(),
                    exploited: mine.iter().filter(|f| f.known_exploited).count(),
                }
            })
            .collect(),
    });
    SiteData {
        inventory: summary,
        generated_at: now,
        total: findings.len(),
        actionable: findings.iter().filter(|f| f.is_actionable()).count(),
        exploited: findings.iter().filter(|f| f.known_exploited).count(),
        sources,
        findings: findings
            .iter()
            .map(|f| Row {
                cve: &f.key,
                vendors: &f.vendors,
                product: &f.product,
                title: &f.title,
                severity: f.severity.map(|s| s.to_string()),
                cvss: f.cvss_score.map(round1),
                score_source: f.score_source.as_deref(),
                epss: f.epss.map(|e| (e * 10_000.0).round() / 10_000.0),
                exploited: f.known_exploited,
                actionable: f.is_actionable(),
                published: f.published.map(|d| d.to_string()),
                first_seen: f.first_seen.to_rfc3339(),
                fix: f.mitigation.as_deref().map(|m| first_line(m, 300)),
                url: f.url.clone().filter(|u| u.starts_with("https://")),
                sources: &f.sources,
                advisories: &f.advisory_ids,
                assets: hits_for(&f.key),
            })
            .collect(),
    }
}

fn round1(x: f32) -> f32 {
    (x * 10.0).round() / 10.0
}

fn first_line(s: &str, max: usize) -> String {
    let line = s
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim();
    if line.chars().count() > max {
        format!("{}…", line.chars().take(max).collect::<String>())
    } else {
        line.to_string()
    }
}

/// Escape text for XML element content and attribute values.
fn xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // Characters XML 1.0 does not allow at all.
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

/// RSS 2.0 feed of the newest actionable findings (by when UniVM first saw
/// them, then by publication date).
pub fn rss(findings: &[Finding], site_url: &str, now: DateTime<Utc>) -> String {
    let mut items: Vec<&Finding> = findings.iter().filter(|f| f.is_actionable()).collect();
    items.sort_by(|a, b| {
        b.first_seen
            .cmp(&a.first_seen)
            .then(b.published.cmp(&a.published))
    });
    items.truncate(FEED_ITEMS);

    let site_url = site_url.trim_end_matches('/');
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str("<rss version=\"2.0\" xmlns:atom=\"http://www.w3.org/2005/Atom\">\n<channel>\n");
    out.push_str("  <title>UniVM: actionable vulnerabilities</title>\n");
    out.push_str(&format!("  <link>{}/</link>\n", xml(site_url)));
    out.push_str(&format!(
        "  <atom:link href=\"{}/feed.xml\" rel=\"self\" type=\"application/rss+xml\"/>\n",
        xml(site_url)
    ));
    out.push_str(
        "  <description>Critical, High and known-exploited vulnerabilities from CISA KEV, CISA ICS advisories, \
         Siemens, Cisco, Schneider Electric, Fortinet and Moxa, collected by UniVM.</description>\n",
    );
    out.push_str(&format!(
        "  <lastBuildDate>{}</lastBuildDate>\n",
        now.to_rfc2822()
    ));

    for f in items {
        let sev = f
            .severity
            .map(|s| s.to_string())
            .unwrap_or_else(|| "Unscored".into());
        let exploited = if f.known_exploited { ", exploited" } else { "" };
        let title = format!(
            "{} ({sev}{exploited}): {} {}",
            f.key,
            f.vendors.join(", "),
            f.product
        );
        let link = if is_cve_id(&f.key) {
            format!("https://www.cve.org/CVERecord?id={}", f.key)
        } else {
            f.url
                .clone()
                .filter(|u| u.starts_with("https://"))
                .unwrap_or_else(|| format!("{site_url}/"))
        };
        let mut desc = f.title.clone();
        if let Some(m) = &f.mitigation {
            desc.push_str(&format!("\nFix: {}", first_line(m, 300)));
        }
        if let Some(e) = f.epss {
            desc.push_str(&format!("\nEPSS: {:.1}%", e * 100.0));
        }
        out.push_str("  <item>\n");
        out.push_str(&format!("    <title>{}</title>\n", xml(&title)));
        out.push_str(&format!("    <link>{}</link>\n", xml(&link)));
        out.push_str(&format!(
            "    <guid isPermaLink=\"false\">univm-{}</guid>\n",
            xml(&f.key)
        ));
        out.push_str(&format!(
            "    <pubDate>{}</pubDate>\n",
            f.first_seen.to_rfc2822()
        ));
        out.push_str(&format!("    <description>{}</description>\n", xml(&desc)));
        out.push_str("  </item>\n");
    }
    out.push_str("</channel>\n</rss>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;
    use chrono::TimeZone;

    fn finding(key: &str, day: u32, severity: Severity, exploited: bool) -> Finding {
        Finding {
            key: key.into(),
            vendors: vec!["Siemens".into()],
            product: "SIMATIC <S7> & \"friends\"".into(),
            affected_products: vec![],
            title: "Title".into(),
            description: "d".into(),
            severity: Some(severity),
            cvss_score: Some(9.81),
            score_source: Some("siemens".into()),
            epss: Some(0.123456),
            epss_percentile: None,
            known_exploited: exploited,
            mitigation: Some("Fix: update\nsecond line".into()),
            published: None,
            url: Some("javascript:alert(1)".into()),
            sources: vec!["siemens".into()],
            advisory_ids: vec!["SSA-1".into()],
            first_seen: Utc.with_ymd_and_hms(2026, 1, day, 0, 0, 0).unwrap(),
        }
    }

    #[test]
    fn xml_escaping() {
        assert_eq!(xml("a<b>&\"c'\u{1}"), "a&lt;b&gt;&amp;&quot;c&apos;");
    }

    #[test]
    fn rss_is_ordered_escaped_and_actionable_only() {
        let fs = vec![
            finding("CVE-2026-1001", 1, Severity::Critical, false),
            finding("CVE-2026-1002", 3, Severity::High, true),
            finding("CVE-2026-1003", 2, Severity::Low, false),
        ];
        let now = Utc.with_ymd_and_hms(2026, 1, 5, 0, 0, 0).unwrap();
        let feed = rss(&fs, "https://example.github.io/UniVM/", now);
        let a = feed.find("CVE-2026-1002").unwrap();
        let b = feed.find("CVE-2026-1001").unwrap();
        assert!(a < b, "newest first");
        assert!(
            !feed.contains("CVE-2026-1003"),
            "low severity is not in the feed"
        );
        assert!(feed.contains("SIMATIC &lt;S7&gt; &amp; &quot;friends&quot;"));
        assert!(!feed.contains("<S7>"));
        assert!(feed.contains("<link>https://www.cve.org/CVERecord?id=CVE-2026-1002</link>"));
        assert!(feed.contains("High, exploited"));
        assert!(feed.contains("https://example.github.io/UniVM/feed.xml"));
        assert!(!feed.contains("javascript:"));
    }

    #[test]
    fn site_data_counts_and_trims() {
        let fs = vec![
            finding("CVE-2026-1001", 1, Severity::Critical, false),
            finding("CVE-2026-1002", 1, Severity::Low, true),
            finding("CVE-2026-1003", 1, Severity::Low, false),
        ];
        let d = site_data(&fs, vec!["siemens"], None, Utc::now());
        assert_eq!((d.total, d.actionable, d.exploited), (3, 2, 1));
        let r = &d.findings[0];
        assert_eq!(r.cvss, Some(9.8));
        assert_eq!(r.epss, Some(0.1235));
        assert_eq!(r.fix.as_deref(), Some("Fix: update"));
        assert_eq!(r.url, None, "non-HTTPS URLs are dropped");
        assert!(d.inventory.is_none() && r.assets.is_empty());
    }

    #[test]
    fn site_data_with_inventory() {
        let fs = vec![finding("CVE-2026-1001", 1, Severity::Critical, true)];
        let inv = Inventory::parse(
            "[organisation]\nname = \"Demo\"\n[[asset]]\nname = \"PLC\"\nvendor = \"Siemens\"\nproduct = \"SIMATIC S7\"",
        )
        .unwrap();
        let ms = vec![Match {
            asset: "PLC".into(),
            finding: "CVE-2026-1001".into(),
            confidence: Confidence::Likely,
            version: VersionStatus::Unknown,
            product: "SIMATIC S7".into(),
        }];
        let d = site_data(&fs, vec![], Some((&inv, &ms)), Utc::now());
        let s = d.inventory.as_ref().unwrap();
        assert_eq!(s.organisation, "Demo");
        assert_eq!(
            (
                s.assets[0].findings,
                s.assets[0].actionable,
                s.assets[0].exploited
            ),
            (1, 1, 1)
        );
        assert_eq!(d.findings[0].assets[0].name, "PLC");
    }
}
