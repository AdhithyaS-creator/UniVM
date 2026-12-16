//! Moxa security advisories: an HTML scraper.
//!
//! Moxa (industrial networking: NPort serial servers, EDS switches, UC
//! computers) publishes advisories only as web pages, so this source parses
//! HTML:
//!
//! 1. The advisory list page has a table of the most recently updated
//!    advisories: ID (`MPSA-…`), title with link, and last-updated date.
//! 2. Each recent advisory page has a summary block (title, ID, release
//!    date), a "Vulnerability Scoring Details" table (CVE, CVSS, severity)
//!    and an "Affected Products and Solutions" table (product series,
//!    affected versions, fix).
//!
//! **Layout-change detection.** Scrapers break silently when a site is
//! redesigned, so every page is checked for the landmarks above. A missing
//! landmark is an error that names what's missing ("no scoring table"),
//! not an empty result. If the list has no advisories, or every advisory
//! page fails, the whole source fails, which surfaces as a warning on the
//! scheduled run.
//!
//! Tables are found by what their headers say (case-insensitive), not by
//! position, so cosmetic changes like reordering or capitalisation don't
//! break parsing.

use super::Source;
use crate::enrich::is_cve_id;
use crate::http::get_text;
use crate::model::{Advisory, Severity};
use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use chrono::{Duration, NaiveDate, Utc};
use reqwest::Url;
use scraper::{ElementRef, Html, Selector};

const LIST_URL: &str =
    "https://www.moxa.com/en/support/product-support/security-advisory/security-advisories-all";

pub struct Moxa {
    pub lookback_days: i64,
    /// Advisory pages fetched per run (the list shows the newest ten).
    pub max_documents: usize,
}

impl Moxa {
    pub fn new(lookback_days: i64) -> Self {
        Self {
            lookback_days,
            max_documents: 10,
        }
    }
}

#[async_trait]
impl Source for Moxa {
    fn name(&self) -> &'static str {
        "moxa"
    }

    async fn fetch(&self, client: &reqwest::Client) -> Result<Vec<Advisory>> {
        let base = Url::parse(LIST_URL)?;
        let list = parse_list(&get_text(client, LIST_URL).await?, &base)?;
        let cutoff = Utc::now().date_naive() - Duration::days(self.lookback_days);
        let recent: Vec<&ListEntry> = list
            .iter()
            .filter(|e| e.updated >= cutoff)
            .take(self.max_documents)
            .collect();
        tracing::info!(
            source = "moxa",
            listed = list.len(),
            recent = recent.len(),
            "downloading advisory pages"
        );

        let mut out = Vec::new();
        let mut failures = 0;
        // Sequential on purpose: a handful of pages, and gentle on the site.
        for entry in &recent {
            let result = async {
                let html = get_text(client, entry.url.as_str()).await?;
                parse_advisory(&html, entry.url.as_str())
            }
            .await;
            match result {
                Ok(mut advisories) => out.append(&mut advisories),
                Err(e) => {
                    failures += 1;
                    tracing::warn!(source = "moxa", id = %entry.id, error = %format!("{e:#}"), "skipping advisory");
                }
            }
        }
        if !recent.is_empty() && failures == recent.len() {
            bail!(
                "moxa: all {failures} advisory pages failed to parse; the page layout has probably changed"
            );
        }
        Ok(out)
    }
}

/// One row of the advisory list.
#[derive(Debug, Clone, PartialEq)]
pub struct ListEntry {
    pub id: String,
    pub title: String,
    pub url: Url,
    pub updated: NaiveDate,
}

fn sel(s: &str) -> Selector {
    Selector::parse(s).expect("static selector")
}

/// Visible text of an element, with whitespace (including &nbsp;) collapsed.
fn text(e: ElementRef) -> String {
    e.text()
        .collect::<Vec<_>>()
        .join(" ")
        .replace('\u{a0}', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn parse_date(s: &str) -> Option<NaiveDate> {
    let s = s.trim();
    ["%b %d, %Y", "%B %d, %Y"]
        .iter()
        .find_map(|f| NaiveDate::parse_from_str(s, f).ok())
}

/// Parse the advisory list page.
pub fn parse_list(html: &str, base: &Url) -> Result<Vec<ListEntry>> {
    let doc = Html::parse_document(html);
    let mut out = Vec::new();
    for row in doc.select(&sel("table tbody tr")) {
        let cells: Vec<ElementRef> = row.select(&sel("td")).collect();
        if cells.len() < 3 {
            continue;
        }
        let id = text(cells[0]);
        if !id.starts_with("MPSA-") {
            continue;
        }
        let Some(link) = cells[1].select(&sel("a[href]")).next() else {
            continue;
        };
        let Ok(url) = base.join(link.value().attr("href").unwrap_or_default()) else {
            continue;
        };
        // Same site and HTTPS only.
        if url.scheme() != "https" || url.host_str() != base.host_str() {
            tracing::warn!(%url, "skipping advisory link outside moxa.com");
            continue;
        }
        // The date cell holds the date twice (a hidden copy for sorting).
        let date_text = cells[2]
            .select(&sel("span"))
            .next()
            .map(text)
            .unwrap_or_else(|| text(cells[2]));
        let Some(updated) = parse_date(&date_text) else {
            tracing::warn!(%id, date_text, "skipping advisory with an unreadable date");
            continue;
        };
        out.push(ListEntry {
            id,
            title: text(link),
            url,
            updated,
        });
    }
    if out.is_empty() {
        bail!("moxa: no advisories found in the list page; the page layout has probably changed");
    }
    Ok(out)
}

/// Phrases Moxa uses when a third-party CVE doesn't affect its products.
const NOT_AFFECTED: &[&str] = &[
    "none of our products are affected",
    "no moxa products are affected",
    "moxa products are not affected",
    "our products are not affected",
];

fn severity_word(s: &str) -> Option<Severity> {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => Some(Severity::Critical),
        "high" => Some(Severity::High),
        "medium" | "moderate" => Some(Severity::Medium),
        "low" => Some(Severity::Low),
        _ => None,
    }
}

/// "CVSS 4.0: 6.9" -> 6.9 (the last number in range 0–10).
fn score_of(s: &str) -> Option<f32> {
    s.split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .filter_map(|t| t.parse::<f32>().ok())
        .rfind(|v| (0.0..=10.0).contains(v))
}

/// A table's header cells, lower-cased.
fn headers(table: ElementRef) -> Vec<String> {
    table
        .select(&sel("thead th, tr th"))
        .map(|h| text(h).to_lowercase())
        .collect()
}

fn column(headers: &[String], needle: &str) -> Option<usize> {
    headers.iter().position(|h| h.contains(needle))
}

/// Parse one advisory page into one record per CVE.
pub fn parse_advisory(html: &str, url: &str) -> Result<Vec<Advisory>> {
    let doc = Html::parse_document(html);

    let title = doc
        .select(&sel("h3.module-block__title"))
        .next()
        .map(text)
        .filter(|t| !t.is_empty())
        .context("layout changed: no advisory title (h3.module-block__title)")?;
    let details: Vec<String> = doc
        .select(&sel("ul.module-block__details li"))
        .map(text)
        .collect();
    let id = details
        .iter()
        .find_map(|d| {
            d.strip_prefix("Security Advisory ID:")
                .map(|s| s.trim().to_string())
        })
        .context("layout changed: no 'Security Advisory ID' in the summary")?;
    let published = details
        .iter()
        .find_map(|d| d.strip_prefix("Release Date:"))
        .and_then(parse_date);
    let description = doc
        .select(&sel("div.text-editor p"))
        .map(text)
        .filter(|t| t.len() > 40)
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");

    let tables: Vec<(ElementRef, Vec<String>)> =
        doc.select(&sel("table")).map(|t| (t, headers(t))).collect();

    // "Response" notices for third-party CVEs that state no Moxa product is
    // affected have no scoring or products table. That's not a layout
    // change: return nothing, quietly.
    let has_scoring = tables
        .iter()
        .any(|(_, h)| column(h, "cve").is_some() && column(h, "base score").is_some());
    if !has_scoring {
        let body = doc
            .select(&sel("div.text-editor"))
            .map(text)
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        if NOT_AFFECTED.iter().any(|p| body.contains(p)) {
            tracing::debug!(%id, "notice: no Moxa products affected");
            return Ok(Vec::new());
        }
    }

    // Scoring table: CVE ID + Base Score (+ Severity).
    let (scoring, sh) = tables
        .iter()
        .find(|(_, h)| column(h, "cve").is_some() && column(h, "base score").is_some())
        .context("layout changed: no vulnerability scoring table (CVE ID / Base Score)")?;
    let (c_cve, c_score, c_sev) = (
        column(sh, "cve").unwrap(),
        column(sh, "base score").unwrap(),
        column(sh, "severity"),
    );
    let mut scored = Vec::new();
    for row in scoring.select(&sel("tbody tr")) {
        let cells: Vec<String> = row.select(&sel("td")).map(text).collect();
        let Some(cve) = cells
            .get(c_cve)
            .map(|c| c.trim().to_string())
            .filter(|c| is_cve_id(c))
        else {
            continue;
        };
        let score = cells.get(c_score).and_then(|s| score_of(s));
        let sev = c_sev
            .and_then(|i| cells.get(i))
            .and_then(|s| severity_word(s))
            .or_else(|| score.and_then(Severity::from_cvss));
        scored.push((cve, score, sev));
    }
    if scored.is_empty() {
        bail!("layout changed: scoring table has no CVE rows");
    }

    // Products table: Product Series + Affected Versions (+ Solutions).
    let (products, ph) = tables
        .iter()
        .find(|(_, h)| {
            column(h, "product series").is_some() && column(h, "affected versions").is_some()
        })
        .context(
            "layout changed: no affected products table (Product Series / Affected Versions)",
        )?;
    let (c_prod, c_ver, c_fix) = (
        column(ph, "product series").unwrap(),
        column(ph, "affected versions").unwrap(),
        column(ph, "solution"),
    );
    let mut affected = Vec::new();
    let mut series = std::collections::BTreeSet::new();
    let mut fixes = Vec::new();
    for row in products.select(&sel("tbody tr")) {
        let cells: Vec<ElementRef> = row.select(&sel("td")).collect();
        let Some(cell) = cells.get(c_prod) else {
            continue;
        };
        // A product cell is either plain text or a heading paragraph with a
        // list of sub-series.
        let mut names: Vec<String> = Vec::new();
        for n in cell
            .select(&sel("p, li"))
            .map(text)
            .filter(|t| !t.is_empty())
        {
            // A <li> can wrap a <p>; count each name once.
            if !names.contains(&n) {
                names.push(n);
            }
        }
        if names.is_empty() {
            names.push(text(*cell));
        }
        let versions = cells
            .get(c_ver)
            .map(|c| {
                c.select(&sel("p"))
                    .next()
                    .map(text)
                    .unwrap_or_else(|| text(*c))
            })
            .unwrap_or_default();
        series.insert(names[0].clone());
        for n in &names {
            affected.push(format!("{n} {versions}").trim().to_string());
        }
        if let Some(fix) = c_fix
            .and_then(|i| cells.get(i))
            .map(|c| text(*c))
            .filter(|f| !f.is_empty())
        {
            fixes.push(format!("Fix: {}: {fix}", names[0]));
        }
    }
    if affected.is_empty() {
        bail!("layout changed: affected products table has no rows");
    }
    let product = {
        let all: Vec<String> = series.into_iter().collect();
        if all.len() > 3 {
            format!("{} and {} more", all[..3].join(", "), all.len() - 3)
        } else {
            all.join(", ")
        }
    };

    Ok(scored
        .into_iter()
        .map(|(cve, score, severity)| Advisory {
            id: format!("{id}/{cve}"),
            source: "moxa".into(),
            cves: vec![cve],
            vendor: "Moxa".into(),
            product: product.clone(),
            affected_products: affected.clone(),
            title: title.clone(),
            description: description.chars().take(2000).collect(),
            severity,
            cvss_score: score,
            known_exploited: false,
            mitigation: (!fixes.is_empty()).then(|| fixes.join("\n").chars().take(2000).collect()),
            published,
            url: Some(url.to_string()),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(format!(
            "{}/tests/fixtures/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    #[test]
    fn list_page() {
        let base = Url::parse(LIST_URL).unwrap();
        let list = parse_list(&fixture("moxa-list.html"), &base).unwrap();
        assert_eq!(list.len(), 10);
        let first = &list[0];
        assert_eq!(first.id, "MPSA-262370");
        assert_eq!(first.updated, NaiveDate::from_ymd_opt(2026, 12, 7).unwrap());
        assert!(first.url.as_str().starts_with(
            "https://www.moxa.com/en/support/product-support/security-advisory/mpsa-262370"
        ));
        assert!(first.title.contains("CVE-2026-10831"));
    }

    #[test]
    fn advisory_with_sub_series() {
        let a =
            parse_advisory(&fixture("moxa-mpsa-262370.html"), "https://www.moxa.com/x").unwrap();
        assert_eq!(a.len(), 1);
        let a = &a[0];
        assert_eq!(a.id, "MPSA-262370/CVE-2026-10831");
        assert_eq!(a.vendor, "Moxa");
        assert_eq!(a.cvss_score, Some(6.9));
        assert_eq!(a.severity, Some(Severity::Medium));
        assert_eq!(a.published, NaiveDate::from_ymd_opt(2026, 6, 16));
        assert!(
            a.affected_products
                .contains(&"NPort 6100/6200 Series Firmware v2.3 and earlier".to_string()),
            "{:?}",
            a.affected_products
        );
        assert!(
            a.affected_products
                .iter()
                .any(|p| p.starts_with("CN2600 Series Firmware v4.6"))
        );
        assert!(a.product.contains("NPort 6000 Series"));
        assert!(
            a.mitigation
                .as_deref()
                .unwrap()
                .contains("Firmware v2.4 or later")
        );
    }

    #[test]
    fn advisory_with_uppercase_headers_and_extra_tables() {
        let a =
            parse_advisory(&fixture("moxa-mpsa-267410.html"), "https://www.moxa.com/y").unwrap();
        let a = &a[0];
        assert_eq!(a.cves, vec!["CVE-2026-46333"]);
        assert_eq!(
            (a.cvss_score, a.severity),
            (Some(7.1), Some(Severity::High))
        );
        // Grouped products ("UC Series" with sub-series), each listed once.
        assert!(
            a.affected_products
                .iter()
                .any(|p| p == "UC-2100 Series Moxa Industrial Linux (MIL)"),
            "{:?}",
            a.affected_products
        );
        let mut sorted = a.affected_products.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), a.affected_products.len(), "no duplicates");
        assert!(
            a.product == "AIG Series, BXP Series, DRP Series and 5 more",
            "{}",
            a.product
        );
    }

    #[test]
    fn layout_change_is_an_error_not_an_empty_result() {
        let page = fixture("moxa-mpsa-262370.html");
        // Scoring table renamed: must fail with a message naming it.
        let broken = page.replace("Base Score", "Score");
        let err = parse_advisory(&broken, "u").unwrap_err().to_string();
        assert!(err.contains("scoring table"), "{err}");
        // Products table gone.
        let broken = page.replace("Product Series", "Model");
        assert!(
            parse_advisory(&broken, "u")
                .unwrap_err()
                .to_string()
                .contains("affected products")
        );
        // Title element gone.
        let broken = page.replace("module-block__title", "headline");
        assert!(
            parse_advisory(&broken, "u")
                .unwrap_err()
                .to_string()
                .contains("title")
        );
        // List page without the table.
        let base = Url::parse(LIST_URL).unwrap();
        assert!(parse_list("<html><body>Maintenance</body></html>", &base).is_err());
    }

    #[test]
    fn not_affected_notice_is_not_a_layout_change() {
        let html = r#"<html><body>
          <h3 class="module-block__title">Moxa's Response Regarding CVE-2026-114938 (Java4Shell)</h3>
          <ul class="module-block__details"><li>Security Advisory ID: MPSA-260003</li><li>Release Date: Nov 24, 2026</li></ul>
          <div class="text-editor"><p>After investigation, none of our products are affected by this vulnerability.</p>
          <table><thead><tr><th>VERSION</th><th>DESCRIPTION</th><th>RELEASE DATE</th></tr></thead></table></div>
        </body></html>"#;
        assert!(parse_advisory(html, "u").unwrap().is_empty());
        // Without that statement, the same page is a layout problem.
        let broken = html.replace("none of our products are affected", "see below");
        assert!(parse_advisory(&broken, "u").is_err());
    }

    #[test]
    fn foreign_links_in_list_are_skipped() {
        let base = Url::parse(LIST_URL).unwrap();
        let html = fixture("moxa-list.html").replacen(
            "/en/support/product-support/security-advisory/mpsa-262370",
            "https://evil.example/mpsa-262370",
            1,
        );
        let list = parse_list(&html, &base).unwrap();
        assert!(
            list.iter()
                .all(|e| e.url.host_str() == Some("www.moxa.com"))
        );
        assert_eq!(list.len(), 9);
    }
}
