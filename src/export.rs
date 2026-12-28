//! Static site export: the data behind the public dashboard and RSS feed.
//!
//! `univm export` writes into a directory that GitHub Pages serves:
//!
//! - `findings.json`: every finding in a compact form, for the dashboard
//!   (`site/index.html`), which filters and sorts it in the browser.
//! - `feed.xml`: RSS 2.0 feed of the most recent actionable findings.
//! - `pulse.json`: a small summary (about 10 KB) for embedding elsewhere, such
//!   as a portfolio page: headline counts, the newest exploited or critical
//!   findings, and new findings per day.
//!
//! The dashboard and feed contain third-party text. The JSON is rendered by
//! the dashboard with `textContent` (never as HTML); the RSS feed escapes all
//! text as XML.

use crate::assets::{self, Confidence, Inventory, Match, VersionStatus};
use crate::enrich::is_cve_id;
use crate::findings::Finding;
use crate::priority::{Criticality, Level};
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
    pub criticality: Option<Criticality>,
    /// Findings matched to this asset, and how many need attention / are exploited.
    pub findings: usize,
    pub actionable: usize,
    pub exploited: usize,
    /// All matched findings by priority, most urgent level first.
    pub levels: Vec<(Level, usize)>,
}

/// One asset a finding affects.
#[derive(Serialize)]
pub struct AssetHit {
    pub name: String,
    pub confidence: Confidence,
    pub version: VersionStatus,
    pub product: String,
    pub level: Level,
    pub reason: String,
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
    let by_finding = inventory
        .map(|(_, ms)| assets::by_finding(ms))
        .unwrap_or_default();
    let hits_for = |key: &str| -> Vec<AssetHit> {
        by_finding
            .get(key)
            .map(|ms| {
                ms.iter()
                    .map(|m| AssetHit {
                        name: m.asset.clone(),
                        confidence: m.confidence,
                        version: m.version,
                        product: m.product.clone(),
                        level: m.level,
                        reason: m.reason.clone(),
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
                    criticality: a.criticality,
                    findings: mine.len(),
                    actionable: mine.iter().filter(|f| f.is_actionable()).count(),
                    exploited: mine.iter().filter(|f| f.known_exploited).count(),
                    levels: Level::ALL
                        .map(|level| {
                            let on_asset = ms.iter().filter(|m| m.asset == a.name);
                            (level, on_asset.filter(|m| m.level == level).count())
                        })
                        .to_vec(),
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

/// Rows in `pulse.json`.
pub const PULSE_ROWS: usize = 60;
/// Rows in `pulse.json`'s industrial list.
pub const PULSE_INDUSTRIAL_ROWS: usize = 10;
/// Industrial vendors UniVM reads directly. IT findings outnumber theirs, so
/// without their own list they rarely make the newest `PULSE_ROWS`.
const INDUSTRIAL_VENDORS: [&str; 3] = ["Siemens", "Schneider Electric", "Moxa"];
/// Days of history in `pulse.json`'s per-day counts.
pub const PULSE_DAYS: i64 = 60;

/// Compact summary for embedding. Field names are short on purpose: this file
/// is fetched on every visit to pages that embed it.
#[derive(Serialize)]
pub struct Pulse {
    pub generated_at: DateTime<Utc>,
    pub total: usize,
    pub actionable: usize,
    pub exploited: usize,
    pub sources: usize,
    /// Newest exploited or critical findings, newest first.
    pub latest: Vec<PulseRow>,
    /// The same, but only scored findings from `INDUSTRIAL_VENDORS`. Rows can
    /// also appear in `latest`.
    pub industrial: Vec<PulseRow>,
    /// Findings published on each of the last `PULSE_DAYS` days, oldest first.
    pub daily: Vec<u32>,
}

#[derive(Serialize)]
pub struct PulseRow {
    #[serde(rename = "c")]
    pub cve: String,
    #[serde(rename = "v")]
    pub vendor: String,
    #[serde(rename = "p")]
    pub product: String,
    /// First letter of the severity: C, H, M or L.
    #[serde(rename = "s")]
    pub severity: String,
    #[serde(rename = "x")]
    pub exploited: u8,
    #[serde(rename = "e")]
    pub epss: Option<f32>,
    #[serde(rename = "k")]
    pub cvss: Option<f32>,
    #[serde(rename = "d")]
    pub published: Option<String>,
}

pub fn pulse(findings: &[Finding], sources: usize, now: DateTime<Utc>) -> Pulse {
    use crate::model::Severity;
    let mut hot: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.known_exploited || f.severity == Some(Severity::Critical))
        .collect();
    hot.sort_by(|a, b| {
        b.published
            .cmp(&a.published)
            .then(b.known_exploited.cmp(&a.known_exploited))
            .then(
                b.cvss_score
                    .unwrap_or(0.0)
                    .total_cmp(&a.cvss_score.unwrap_or(0.0)),
            )
            .then(a.key.cmp(&b.key))
    });
    let today = now.date_naive();
    let mut daily = vec![0u32; PULSE_DAYS as usize];
    for f in findings {
        if let Some(d) = f.published {
            let age = (today - d).num_days();
            if (0..PULSE_DAYS).contains(&age) {
                daily[(PULSE_DAYS - 1 - age) as usize] += 1;
            }
        }
    }
    Pulse {
        generated_at: now,
        total: findings.len(),
        actionable: findings.iter().filter(|f| f.is_actionable()).count(),
        exploited: findings.iter().filter(|f| f.known_exploited).count(),
        sources,
        latest: hot
            .iter()
            .take(PULSE_ROWS)
            .map(|f| pulse_row(f, f.vendors.first().map_or("", String::as_str)))
            .collect(),
        industrial: hot
            .iter()
            .filter(|f| f.severity.is_some())
            .filter_map(|f| {
                let vendor = INDUSTRIAL_VENDORS.into_iter().find(|v| f.has_vendor(v))?;
                Some(pulse_row(f, vendor))
            })
            .take(PULSE_INDUSTRIAL_ROWS)
            .collect(),
        daily,
    }
}

fn pulse_row(f: &Finding, vendor: &str) -> PulseRow {
    PulseRow {
        cve: f.key.clone(),
        vendor: vendor.to_string(),
        product: first_line(f.product_of(vendor), 60),
        severity: f
            .severity
            .map(|s| {
                s.to_string()
                    .chars()
                    .take(1)
                    .collect::<String>()
                    .to_uppercase()
            })
            .unwrap_or_default(),
        exploited: f.known_exploited as u8,
        epss: f.epss.map(|e| (e * 10_000.0).round() / 10_000.0),
        cvss: f.cvss_score.map(round1),
        published: f.published.map(|d| d.to_string()),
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
            vendor_products: Default::default(),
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
    fn pulse_is_small_newest_first_and_counts_days() {
        use chrono::NaiveDate;
        let now = Utc.with_ymd_and_hms(2026, 3, 1, 12, 0, 0).unwrap();
        let mut a = finding("CVE-2026-0001", 1, Severity::Critical, false);
        a.published = NaiveDate::from_ymd_opt(2026, 2, 27);
        let mut b = finding("CVE-2026-0002", 1, Severity::High, true);
        b.published = NaiveDate::from_ymd_opt(2026, 3, 1);
        let mut c = finding("CVE-2026-0003", 1, Severity::High, false); // not hot
        c.published = NaiveDate::from_ymd_opt(2026, 3, 1);
        let mut old = finding("CVE-2020-0004", 1, Severity::Critical, false);
        old.published = NaiveDate::from_ymd_opt(2020, 1, 1);
        // b affects an IT vendor too; a is IT only.
        a.vendors = vec!["Mitel".into()];
        b.vendors = vec!["Cisco".into(), "Siemens".into()];
        b.product = "IOS XE".into();
        b.vendor_products = [("Cisco", "IOS XE"), ("Siemens", "SCALANCE")]
            .map(|(v, p)| (v.to_string(), p.to_string()))
            .into();
        let p = pulse(&[a, b, c, old], 7, now);
        let ot: Vec<(&str, &str)> = p
            .industrial
            .iter()
            .map(|r| (r.cve.as_str(), r.vendor.as_str()))
            .collect();
        assert_eq!(
            ot,
            [("CVE-2026-0002", "Siemens"), ("CVE-2020-0004", "Siemens")]
        );
        let keys: Vec<&str> = p.latest.iter().map(|r| r.cve.as_str()).collect();
        assert_eq!(keys, ["CVE-2026-0002", "CVE-2026-0001", "CVE-2020-0004"]);
        // Each row names that vendor's own product.
        assert_eq!(p.industrial[0].product, "SCALANCE");
        assert_eq!(
            (p.latest[0].vendor.as_str(), p.latest[0].product.as_str()),
            ("Cisco", "IOS XE")
        );
        assert_eq!(p.latest[0].severity, "H");
        assert_eq!(p.latest[0].exploited, 1);
        assert_eq!(p.daily.len(), PULSE_DAYS as usize);
        assert_eq!(p.daily[59], 2); // today: b and c
        assert_eq!(p.daily[57], 1); // two days ago: a
        assert_eq!(p.daily.iter().sum::<u32>(), 3); // 2020 is out of range
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains("\"c\":\"CVE-2026-0002\""));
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
            level: Level::Soon,
            reason: "exploited".into(),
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
        // The names the dashboard's script relies on.
        let json = serde_json::to_value(&d).unwrap();
        assert_eq!(
            json["inventory"]["assets"][0]["levels"],
            serde_json::json!([
                ["act_now", 0],
                ["soon", 1],
                ["scheduled", 0],
                ["monitor", 0]
            ])
        );
        let hit = &json["findings"][0]["assets"][0];
        assert_eq!(
            (&hit["level"], &hit["reason"]),
            (&"soon".into(), &"exploited".into())
        );
    }
}
