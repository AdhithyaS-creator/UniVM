//! Digest of what changed in a run, as Markdown (GitHub issue) or plain
//! text (email).
//!
//! Everything in a digest except UniVM's own words comes from third-party
//! feeds, so it is treated as untrusted:
//!
//! - Markdown control characters are escaped, so a product name can't break
//!   the table, inject links or images, or hide text.
//! - `@` is neutralised so a feed can't make the issue ping GitHub users.
//! - Links are only built by UniVM itself (cve.org, and HTTPS advisory URLs).
//! - Text is truncated and the number of rows is capped, keeping the issue
//!   well under GitHub's size limit.

use crate::assets::Match;
use crate::enrich::is_cve_id;
use crate::findings::{ChangeKind, Finding};
use chrono::NaiveDate;
use std::collections::BTreeMap;

/// Rows shown in one digest; the rest are summarised as "and N more".
pub const MAX_ROWS: usize = 50;
/// Assets named per finding, most urgent first. Together with `MAX_ROWS` this
/// keeps the digest under GitHub's 65,536 characters.
const MAX_ASSETS: usize = 2;

pub struct Digest<'a> {
    pub date: NaiveDate,
    pub changes: &'a [(ChangeKind, &'a Finding)],
    pub total_findings: usize,
    /// Finding key -> the organisation's assets it affects, most urgent first,
    /// when an inventory is in use (see [`crate::assets::by_finding`]).
    pub assets: Option<&'a BTreeMap<String, Vec<&'a Match>>>,
}

impl Digest<'_> {
    fn count(&self, kind: ChangeKind) -> usize {
        self.changes.iter().filter(|(k, _)| *k == kind).count()
    }

    fn assets_of(&self, f: &Finding) -> Option<&Vec<&Match>> {
        self.assets
            .and_then(|m| m.get(&f.key))
            .filter(|v| !v.is_empty())
    }

    fn affecting_assets(&self) -> usize {
        self.changes
            .iter()
            .filter(|(_, f)| self.assets_of(f).is_some())
            .count()
    }

    /// e.g. "UniVM: 2 now exploited, 5 new, 1 affecting your assets (2026-12-16)"
    pub fn title(&self) -> String {
        let parts: Vec<String> = [
            (ChangeKind::NowExploited, "now exploited"),
            (ChangeKind::New, "new"),
            (ChangeKind::SeverityRaised, "severity raised"),
        ]
        .into_iter()
        .filter_map(|(k, label)| match self.count(k) {
            0 => None,
            n => Some(format!("{n} {label}")),
        })
        .collect();
        let assets = match self.affecting_assets() {
            n if n > 0 && self.assets.is_some() => format!(", {n} affecting your assets"),
            _ => String::new(),
        };
        format!("UniVM: {}{assets} ({})", parts.join(", "), self.date)
    }

    pub fn markdown(&self) -> String {
        let asset_col = self.assets.is_some();
        let mut out = format!(
            "**{} finding(s) need attention** out of {} tracked. Exploited first, then by severity and EPSS.\n\n",
            self.changes.len(),
            self.total_findings
        );
        if asset_col {
            out.push_str(&format!(
                "**{} of them affect your assets** (last column).\n\n",
                self.affecting_assets()
            ));
        }
        out.push_str(
            "| Change | CVE | Severity | EPSS | Exploited | Vendor | Product | Fix / advisory |",
        );
        out.push_str(if asset_col { " Your assets |\n" } else { "\n" });
        out.push_str("|---|---|---|---|---|---|---|---|");
        out.push_str(if asset_col { "---|\n" } else { "\n" });
        for (kind, f) in self.changes.iter().take(MAX_ROWS) {
            let cve = if is_cve_id(&f.key) {
                format!("[{0}](https://www.cve.org/CVERecord?id={0})", f.key)
            } else {
                md(&f.key, 40)
            };
            let advisory = match &f.url {
                Some(u) if is_safe_url(u) => format!("[advisory]({u})"),
                _ => String::new(),
            };
            let fix = f
                .mitigation
                .as_deref()
                .map(|m| md(first_line(m), 100))
                .unwrap_or_default();
            let assets = if asset_col {
                let cell = self.assets_of(f).map(|ms| asset_cell(ms));
                format!(" {} |", cell.unwrap_or_default())
            } else {
                String::new()
            };
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} | {} {} |{assets}\n",
                label(*kind),
                cve,
                severity(f),
                epss(f),
                if f.known_exploited { "**yes**" } else { "" },
                md(&f.vendors.join(", "), 40),
                md(&f.product, 70),
                fix,
                advisory,
            ));
        }
        if self.changes.len() > MAX_ROWS {
            out.push_str(&format!(
                "\n…and {} more. Run `univm list` for the full set.\n",
                self.changes.len() - MAX_ROWS
            ));
        }
        out.push_str(
            "\n---\n*Posted automatically by [UniVM](https://github.com/AdhithyaS-creator/UniVM). \
             Sources: CISA KEV, CISA ICS advisories, Siemens, Cisco, Schneider Electric, Fortinet, Moxa; scores from CVE records and FIRST EPSS.*\n",
        );
        out
    }

    pub fn plain_text(&self) -> String {
        let mut out = format!(
            "{}\n\n{} finding(s) need attention out of {} tracked.\n\n",
            self.title(),
            self.changes.len(),
            self.total_findings
        );
        for (kind, f) in self.changes.iter().take(MAX_ROWS) {
            out.push_str(&format!(
                "[{}] {}  {}  EPSS {}{}\n  {} | {}\n",
                label(*kind),
                f.key,
                severity(f),
                epss(f),
                if f.known_exploited { "  EXPLOITED" } else { "" },
                clean(&f.vendors.join(", "), 60),
                clean(&f.product, 100),
            ));
            if let Some(ms) = self.assets_of(f) {
                out.push_str("  Affects your assets:\n");
                for m in ms.iter().take(MAX_ASSETS) {
                    out.push_str(&format!(
                        "    {}: {} ({})\n",
                        clean(&m.asset, 60),
                        m.level,
                        m.reason
                    ));
                }
                if ms.len() > MAX_ASSETS {
                    out.push_str(&format!("    ...and {} more\n", ms.len() - MAX_ASSETS));
                }
            }
            if let Some(m) = &f.mitigation {
                out.push_str(&format!("  Fix: {}\n", clean(first_line(m), 200)));
            }
            if let Some(u) = f.url.as_deref().filter(|u| is_safe_url(u)) {
                out.push_str(&format!("  {u}\n"));
            }
            out.push('\n');
        }
        if self.changes.len() > MAX_ROWS {
            out.push_str(&format!("...and {} more.\n", self.changes.len() - MAX_ROWS));
        }
        out
    }
}

/// The "Your assets" cell: each asset with its priority and the reason.
fn asset_cell(ms: &[&Match]) -> String {
    let mut lines: Vec<String> = ms
        .iter()
        .take(MAX_ASSETS)
        .map(|m| format!("**{}**: {} ({})", md(&m.asset, 60), m.level, m.reason))
        .collect();
    if ms.len() > MAX_ASSETS {
        lines.push(format!("…and {} more", ms.len() - MAX_ASSETS));
    }
    lines.join("<br>")
}

fn label(kind: ChangeKind) -> &'static str {
    match kind {
        ChangeKind::New => "NEW",
        ChangeKind::NowExploited => "NOW EXPLOITED",
        ChangeKind::SeverityRaised => "SEVERITY UP",
    }
}

fn severity(f: &Finding) -> String {
    match (f.severity, f.cvss_score) {
        (Some(s), Some(c)) => format!("{s} ({c:.1})"),
        (Some(s), None) => s.to_string(),
        _ => "-".into(),
    }
}

fn epss(f: &Finding) -> String {
    f.epss
        .map(|e| format!("{:.1}%", e * 100.0))
        .unwrap_or_else(|| "-".into())
}

fn first_line(s: &str) -> &str {
    s.lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
}

/// Only HTTPS links without characters that could break out of Markdown.
fn is_safe_url(u: &str) -> bool {
    u.starts_with("https://")
        && u.len() < 500
        && !u
            .chars()
            .any(|c| c.is_whitespace() || "()<>[]\"'`|".contains(c))
}

/// Collapse whitespace, drop control characters, neutralise @mentions, truncate.
fn clean(s: &str, max: usize) -> String {
    let collapsed: String = s
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    // A zero-width space after @ stops GitHub turning "@name" into a mention.
    let safe = collapsed.replace('@', "@\u{200B}");
    if safe.chars().count() > max {
        format!("{}…", safe.chars().take(max).collect::<String>())
    } else {
        safe
    }
}

/// [`clean`] plus escaping of Markdown control characters for a table cell.
fn md(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in clean(s, max).chars() {
        if "\\`*_{}[]()<>#+!|~".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::{Confidence, VersionStatus, by_finding};
    use crate::model::Severity;
    use crate::priority::Level;
    use chrono::Utc;

    fn finding(key: &str) -> Finding {
        Finding {
            key: key.into(),
            vendors: vec!["Cisco".into()],
            product: "Cisco IOS XE".into(),
            vendor_products: Default::default(),
            affected_products: vec![],
            title: "t".into(),
            description: "d".into(),
            severity: Some(Severity::Critical),
            cvss_score: Some(9.8),
            score_source: Some("cisco".into()),
            epss: Some(0.123),
            epss_percentile: Some(0.9),
            known_exploited: true,
            mitigation: Some("Fix: upgrade to 17.9.4 (https://x)\nmore".into()),
            published: None,
            url: Some(
                "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/x"
                    .into(),
            ),
            sources: vec!["cisco".into()],
            advisory_ids: vec![],
            first_seen: Utc::now(),
        }
    }

    #[test]
    fn title_counts_each_kind() {
        let a = finding("CVE-2026-1");
        let b = finding("CVE-2026-2");
        let c = finding("CVE-2026-3");
        let changes = vec![
            (ChangeKind::NowExploited, &a),
            (ChangeKind::New, &b),
            (ChangeKind::New, &c),
        ];
        let d = Digest {
            date: NaiveDate::from_ymd_opt(2026, 12, 16).unwrap(),
            changes: &changes,
            total_findings: 10,
            assets: None,
        };
        assert_eq!(d.title(), "UniVM: 1 now exploited, 2 new (2026-12-16)");
    }

    #[test]
    fn markdown_row() {
        let a = finding("CVE-2026-1234");
        let changes = vec![(ChangeKind::New, &a)];
        let d = Digest {
            date: NaiveDate::from_ymd_opt(2026, 12, 16).unwrap(),
            changes: &changes,
            total_findings: 1,
            assets: None,
        };
        let md = d.markdown();
        assert!(md.contains("[CVE-2026-1234](https://www.cve.org/CVERecord?id=CVE-2026-1234)"));
        assert!(md.contains("Critical (9.8)"));
        assert!(md.contains("12.3%"));
        assert!(md.contains("**yes**"));
        assert!(md.contains("[advisory](https://sec.cloudapps.cisco.com/"));
        assert!(
            !md.contains("more\n|"),
            "only the first line of the fix is shown"
        );
    }

    #[test]
    fn hostile_feed_text_is_neutralised() {
        let mut f = finding("CVE-2026-1");
        f.product = "Evil | ![x](https://track.example/p.png) [click](https://phish.example) @octocat\n# heading".into();
        f.url = Some("javascript:alert(1)".into());
        let changes = vec![(ChangeKind::New, &f)];
        let d = Digest {
            date: NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(),
            changes: &changes,
            total_findings: 1,
            assets: None,
        };
        let md = d.markdown();
        let row = md.lines().find(|l| l.contains("CVE-2026-1")).unwrap();
        assert!(!row.contains("![x]("), "image must be escaped: {row}");
        assert!(!row.contains("[click]("), "link must be escaped: {row}");
        assert!(row.contains("\\|"), "pipe must be escaped");
        assert!(!row.contains("@octocat"), "mention must be neutralised");
        assert!(!md.contains("javascript:"), "non-HTTPS URLs are dropped");
        assert_eq!(
            md.lines().filter(|l| l.contains("CVE-2026-1")).count(),
            1,
            "newline can't start a new line"
        );
    }

    #[test]
    fn rows_are_capped() {
        let fs: Vec<Finding> = (0..MAX_ROWS + 5)
            .map(|i| finding(&format!("CVE-2026-{}", 1000 + i)))
            .collect();
        let changes: Vec<_> = fs.iter().map(|f| (ChangeKind::New, f)).collect();
        let d = Digest {
            date: NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(),
            changes: &changes,
            total_findings: 99,
            assets: None,
        };
        assert!(d.markdown().contains("…and 5 more"));
        assert!(d.plain_text().contains("...and 5 more"));
    }

    #[test]
    fn asset_column_and_title() {
        let a = finding("CVE-2026-1234");
        let b = finding("CVE-2026-5678");
        let changes = vec![(ChangeKind::New, &a), (ChangeKind::New, &b)];
        let on = |asset: &str, level, reason: &str| Match {
            asset: asset.into(),
            finding: "CVE-2026-1234".into(),
            confidence: Confidence::Exact,
            version: VersionStatus::Affected,
            product: "p".into(),
            level,
            reason: reason.into(),
        };
        let matches = [
            on("Filtration | PLC", Level::Soon, "critical severity"),
            on("Lab PLC", Level::Scheduled, "high severity"),
            on("Spare PLC", Level::Monitor, "low severity"),
        ];
        let map = by_finding(&matches);
        let d = Digest {
            date: NaiveDate::from_ymd_opt(2026, 12, 16).unwrap(),
            changes: &changes,
            total_findings: 2,
            assets: Some(&map),
        };
        assert_eq!(
            d.title(),
            "UniVM: 2 new, 1 affecting your assets (2026-12-16)"
        );
        let md = d.markdown();
        assert!(md.contains("Your assets |"));
        assert!(
            md.contains(
                "| **Filtration \\| PLC**: soon (critical severity)\
                 <br>**Lab PLC**: scheduled (high severity)<br>…and 1 more |"
            ),
            "{md}"
        );
        assert!(d.plain_text().contains(
            "  Affects your assets:\n    Filtration | PLC: soon (critical severity)\n    \
             Lab PLC: scheduled (high severity)\n    ...and 1 more\n"
        ));
    }

    #[test]
    fn safe_urls() {
        assert!(is_safe_url(
            "https://cert-portal.siemens.com/productcert/csaf/ssa-1.json"
        ));
        assert!(!is_safe_url("http://x"));
        assert!(!is_safe_url("https://x/a)b"));
        assert!(!is_safe_url("https://x/a b"));
    }
}
