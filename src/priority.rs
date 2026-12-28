//! Priority: how urgently one finding matters on one asset, and why.
//!
//! The result is a named level, not a score: a number would suggest a
//! precision that isn't there, and couldn't be explained in one line. The
//! level comes from a small table (see [`level`]) that combines how likely an
//! attack is (known exploitation, EPSS), how bad it would be (severity) and
//! how much the asset matters (criticality).
//!
//! Priorities use only the finding and the inventory. They must never depend
//! on triage decisions, because they appear in the public export and digest.

use crate::assets::{Confidence, VersionStatus};
use crate::findings::Finding;
use crate::model::Severity;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fmt;

/// EPSS from which exploitation counts as likely: a 10% chance in 30 days.
pub const LIKELY_EPSS: f32 = 0.10;

/// How much an asset matters. Anything else in an inventory is an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Criticality {
    High,
    Medium,
    Low,
}

impl fmt::Display for Criticality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        })
    }
}

/// How soon to act. Ordered: a greater level is more urgent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Nothing to do yet; watch for changes.
    Monitor,
    /// Fix in the next planned maintenance.
    Scheduled,
    /// Fix ahead of planned maintenance.
    Soon,
    /// Fix or contain it today.
    ActNow,
}

impl Level {
    /// Most urgent first.
    pub const ALL: [Level; 4] = [Self::ActNow, Self::Soon, Self::Scheduled, Self::Monitor];
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `pad` rather than `write_str`, so `{:<10}` lines up in tables.
        f.pad(match self {
            Self::ActNow => "act now",
            Self::Soon => "soon",
            Self::Scheduled => "scheduled",
            Self::Monitor => "monitor",
        })
    }
}

/// The priority table. The first row that fits the finding decides.
pub fn level(f: &Finding, criticality: Criticality) -> Level {
    use Criticality::{High, Low, Medium};
    let by_asset = |high, medium, low| match criticality {
        High => high,
        Medium => medium,
        Low => low,
    };
    if f.known_exploited {
        by_asset(Level::ActNow, Level::Soon, Level::Soon)
    } else if likely_exploited(f) {
        by_asset(Level::Soon, Level::Soon, Level::Scheduled)
    } else if f.severity == Some(Severity::Critical) {
        by_asset(Level::Soon, Level::Scheduled, Level::Scheduled)
    } else if f.severity == Some(Severity::High) {
        by_asset(Level::Scheduled, Level::Scheduled, Level::Monitor)
    } else {
        Level::Monitor
    }
}

fn likely_exploited(f: &Finding) -> bool {
    f.epss.is_some_and(|e| e >= LIKELY_EPSS)
}

/// One line on why a finding has its level: the fact that decided it, the
/// asset's criticality, and what is uncertain about the match. Built only
/// from UniVM's own words and numbers, never from feed text.
pub fn reason(
    f: &Finding,
    criticality: Option<Criticality>,
    confidence: Confidence,
    version: VersionStatus,
) -> String {
    let why = if f.known_exploited {
        "exploited".to_string()
    } else if let Some(e) = f.epss.filter(|_| likely_exploited(f)) {
        format!("{:.1}% chance of exploitation within 30 days", e * 100.0)
    } else {
        match f.severity {
            Some(s) => format!("{} severity", s.to_string().to_lowercase()),
            None => "no severity yet".into(),
        }
    };
    let asset = match criticality {
        Some(c) => format!("on a {c}-criticality asset"),
        None => format!(
            "on a {}-criticality asset (criticality not set)",
            Criticality::default()
        ),
    };
    let doubt = match (version, confidence) {
        (VersionStatus::Unknown, _) => ", confirm version",
        (VersionStatus::Affected, Confidence::Likely) => ", matched by name",
        (VersionStatus::Affected, Confidence::Exact) => "",
    };
    format!("{why}, {asset}{doubt}")
}

/// Used when an inventory doesn't set one; [`reason`] says so.
impl Default for Criticality {
    fn default() -> Self {
        Self::Medium
    }
}

/// Order for findings on one asset, most urgent first: level, then
/// exploited, EPSS, severity and newest.
pub fn compare((la, a): (Level, &Finding), (lb, b): (Level, &Finding)) -> Ordering {
    lb.cmp(&la)
        .then(b.known_exploited.cmp(&a.known_exploited))
        .then(b.epss.unwrap_or(0.0).total_cmp(&a.epss.unwrap_or(0.0)))
        .then(b.severity.cmp(&a.severity))
        .then(b.published.cmp(&a.published))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{NaiveDate, Utc};

    fn finding(exploited: bool, epss: Option<f32>, severity: Option<Severity>) -> Finding {
        Finding {
            key: "CVE-2026-1".into(),
            vendors: vec!["Siemens".into()],
            product: "p".into(),
            vendor_products: Default::default(),
            affected_products: vec![],
            title: "t".into(),
            description: "d".into(),
            severity,
            cvss_score: None,
            score_source: None,
            epss,
            epss_percentile: None,
            known_exploited: exploited,
            mitigation: None,
            published: None,
            url: None,
            sources: vec![],
            advisory_ids: vec![],
            first_seen: Utc::now(),
        }
    }

    /// Every cell of the table in SPEC.md.
    #[test]
    fn every_cell_of_the_table() {
        use Level::*;
        let critical = Some(Severity::Critical);
        let high = Some(Severity::High);
        let medium = Some(Severity::Medium);
        let rows = [
            // Exploitation decides, whatever the scores say.
            (finding(true, None, None), [ActNow, Soon, Soon]),
            (finding(true, Some(0.9), critical), [ActNow, Soon, Soon]),
            // So does a likely exploitation, even at medium severity.
            (finding(false, Some(0.5), medium), [Soon, Soon, Scheduled]),
            (finding(false, Some(0.5), critical), [Soon, Soon, Scheduled]),
            (
                finding(false, Some(0.01), critical),
                [Soon, Scheduled, Scheduled],
            ),
            (finding(false, None, high), [Scheduled, Scheduled, Monitor]),
            (finding(false, None, medium), [Monitor; 3]),
            (finding(false, None, Some(Severity::Low)), [Monitor; 3]),
            (finding(false, None, None), [Monitor; 3]),
        ];
        for (f, expected) in rows {
            let got = [Criticality::High, Criticality::Medium, Criticality::Low]
                .map(|criticality| level(&f, criticality));
            assert_eq!(
                got, expected,
                "exploited {}, EPSS {:?}, {:?}",
                f.known_exploited, f.epss, f.severity
            );
        }
    }

    #[test]
    fn epss_threshold_is_inclusive() {
        let at = |epss| {
            level(
                &finding(false, Some(epss), Some(Severity::Low)),
                Criticality::High,
            )
        };
        assert_eq!(at(0.10), Level::Soon);
        assert_eq!(at(0.0999), Level::Monitor);
    }

    #[test]
    fn reasons() {
        use Confidence::{Exact, Likely};
        use VersionStatus::{Affected, Unknown};
        let exploited = finding(true, Some(0.9), Some(Severity::Critical));
        let likely = finding(false, Some(0.123), Some(Severity::High));
        let critical = finding(false, Some(0.01), Some(Severity::Critical));
        let unscored = finding(false, None, None);
        let high = Some(Criticality::High);
        for (got, expected) in [
            (
                reason(&exploited, high, Exact, Affected),
                "exploited, on a high-criticality asset",
            ),
            (
                reason(&likely, Some(Criticality::Low), Exact, Affected),
                "12.3% chance of exploitation within 30 days, on a low-criticality asset",
            ),
            (
                reason(&critical, None, Exact, Affected),
                "critical severity, on a medium-criticality asset (criticality not set)",
            ),
            (
                reason(&unscored, high, Exact, Affected),
                "no severity yet, on a high-criticality asset",
            ),
            (
                reason(&exploited, high, Exact, Unknown),
                "exploited, on a high-criticality asset, confirm version",
            ),
            (
                reason(&exploited, high, Likely, Unknown),
                "exploited, on a high-criticality asset, confirm version",
            ),
            (
                reason(&exploited, high, Likely, Affected),
                "exploited, on a high-criticality asset, matched by name",
            ),
        ] {
            assert_eq!(got, expected);
        }
    }

    #[test]
    fn order_within_a_level() {
        let high = Some(Severity::High);
        let mut newest = finding(false, Some(0.2), high);
        newest.published = NaiveDate::from_ymd_opt(2026, 3, 1);
        // Already in order; each step is decided by the next rule.
        let sorted = [
            (Level::ActNow, finding(false, None, None)),
            (Level::Soon, finding(true, None, None)),
            (Level::Soon, finding(false, Some(0.3), high)),
            (
                Level::Soon,
                finding(false, Some(0.2), Some(Severity::Critical)),
            ),
            (Level::Soon, newest),
            (Level::Soon, finding(false, Some(0.2), high)),
            (Level::Monitor, finding(true, Some(0.9), high)),
        ];
        for pair in sorted.windows(2) {
            let [(la, a), (lb, b)] = pair else {
                unreachable!()
            };
            assert_eq!(compare((*la, a), (*lb, b)), Ordering::Less);
        }
    }

    #[test]
    fn json_and_display_names() {
        for (level, json, text) in [
            (Level::ActNow, "\"act_now\"", "act now"),
            (Level::Soon, "\"soon\"", "soon"),
            (Level::Scheduled, "\"scheduled\"", "scheduled"),
            (Level::Monitor, "\"monitor\"", "monitor"),
        ] {
            assert_eq!(serde_json::to_string(&level).unwrap(), json);
            assert_eq!(level.to_string(), text);
        }
        assert!(Level::ALL.is_sorted_by(|a, b| a > b));
    }
}
