//! Triage: the user's own decision on a finding (patched, accepted risk, not
//! affected), so handled findings stop asking for attention.
//!
//! Decisions are private. They live in the local database, apart from
//! [`Finding`], which is what the public export and the digest are built from.
//! Never pass a [`Decision`] to [`crate::export`] or [`crate::report`].
//!
//! Whether a decision still holds is worked out each time it is read, so an
//! acceptance ends on its own without anything having to update the database.

use crate::findings::{ChangeKind, Finding};
use anyhow::{Result, bail};
use chrono::{DateTime, NaiveDate, Utc};
use std::collections::{HashMap, HashSet};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Status {
    /// No decision: needs attention (the default).
    Open,
    /// The fix is installed.
    Patched,
    /// The risk is accepted until a date.
    Accepted,
    /// The finding doesn't apply here.
    NotAffected,
}

impl Status {
    pub const ALL: [Status; 4] = [Self::Open, Self::Patched, Self::Accepted, Self::NotAffected];

    /// The name used on the command line and in the database.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Patched => "patched",
            Self::Accepted => "accepted",
            Self::NotAffected => "not-affected",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A recorded decision. `Open` is never stored: it means there is none.
#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub status: Status,
    pub reason: Option<String>,
    /// Last day (UTC) an acceptance covers.
    pub expires: Option<NaiveDate>,
    /// Whether the finding was already known-exploited when this was decided.
    /// Tells "accepted despite exploitation" from "exploited since".
    pub exploited_when_set: bool,
    pub decided_at: DateTime<Utc>,
}

/// Whether a decision still applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Holds,
    Expired,
    /// Accepted, then became known-exploited.
    NowExploited,
}

/// Decisions by finding key.
pub type Decisions = HashMap<String, Decision>;

impl Decision {
    /// Check the rules for each status and build a decision.
    pub fn new(
        status: Status,
        reason: Option<&str>,
        expires: Option<NaiveDate>,
        known_exploited: bool,
        now: DateTime<Utc>,
    ) -> Result<Self> {
        // Collapse whitespace so a blank reason counts as missing.
        let reason = reason
            .map(|r| r.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|r| !r.is_empty());
        match (status, expires) {
            (Status::Open, _) => bail!("open means no decision, so there is nothing to record"),
            (Status::Accepted, _) if reason.is_none() => bail!("accepted needs --reason"),
            (Status::Accepted, None) => bail!("accepted needs --until YYYY-MM-DD"),
            (Status::Accepted, Some(d)) if d <= now.date_naive() => {
                bail!("--until must be after today ({} UTC)", now.date_naive())
            }
            (Status::Patched | Status::NotAffected, Some(_)) => {
                bail!("--until only applies to accepted")
            }
            _ => {}
        }
        Ok(Self {
            status,
            reason,
            expires,
            exploited_when_set: known_exploited,
            decided_at: now,
        })
    }

    /// Only an acceptance can end by itself; other decisions hold until changed.
    pub fn standing(&self, known_exploited: bool, today: NaiveDate) -> Standing {
        if self.status != Status::Accepted {
            Standing::Holds
        } else if known_exploited && !self.exploited_when_set {
            Standing::NowExploited
        } else if self.expires.is_none_or(|d| today > d) {
            Standing::Expired
        } else {
            Standing::Holds
        }
    }
}

/// The status of a finding: its decision if that still holds, else open.
pub fn status_of(decisions: &Decisions, f: &Finding, today: NaiveDate) -> Status {
    match decisions.get(&f.key) {
        Some(d) if d.standing(f.known_exploited, today) == Standing::Holds => d.status,
        _ => Status::Open,
    }
}

/// The changes that should alert: those on findings that are still open.
pub fn alerts<'a>(
    changes: &[(ChangeKind, &'a Finding)],
    decisions: &Decisions,
    today: NaiveDate,
) -> Vec<(ChangeKind, &'a Finding)> {
    changes
        .iter()
        .filter(|(_, f)| status_of(decisions, f, today) == Status::Open)
        .copied()
        .collect()
}

/// Findings with an acceptance that exploitation would end. An update must
/// report these if they turn exploited, even when the news comes from a source
/// whose first import is otherwise a silent baseline.
pub fn ends_if_exploited(
    decisions: &Decisions,
    findings: &[Finding],
    today: NaiveDate,
) -> HashSet<String> {
    findings
        .iter()
        .filter(|f| !f.known_exploited && status_of(decisions, f, today) == Status::Accepted)
        .map(|f| f.key.clone())
        .collect()
}

/// Findings whose acceptance has run out, with its last day, oldest first.
pub fn expired<'a>(
    decisions: &Decisions,
    findings: &'a [Finding],
    today: NaiveDate,
) -> Vec<(&'a str, NaiveDate)> {
    let mut out: Vec<(&str, NaiveDate)> = findings
        .iter()
        .filter_map(|f| {
            let d = decisions.get(&f.key)?;
            (d.standing(f.known_exploited, today) == Standing::Expired)
                .then_some((f.key.as_str(), d.expires?))
        })
        .collect();
    out.sort_by_key(|(key, date)| (*date, *key));
    out
}

/// The status of a finding in words, for `univm triage`.
pub fn describe(decision: Option<&Decision>, known_exploited: bool, today: NaiveDate) -> String {
    let Some(d) = decision else {
        return "Status: open (no decision)".into();
    };
    let until = d.expires.map(|e| e.to_string()).unwrap_or_default();
    let mut out = match d.standing(known_exploited, today) {
        Standing::Holds if d.expires.is_some() => format!("Status: {} until {until}", d.status),
        Standing::Holds => format!("Status: {}", d.status),
        Standing::Expired => format!("Status: open (acceptance expired after {until})"),
        Standing::NowExploited => "Status: open (known-exploited since it was accepted)".into(),
    };
    if let Some(r) = &d.reason {
        out.push_str(&format!("\nReason: {r}"));
    }
    out.push_str(&format!("\nDecided: {}", d.decided_at.date_naive()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::{changes, merge};
    use crate::model::{Advisory, Severity};
    use crate::report::Digest;
    use crate::store::Stored;
    use chrono::TimeZone;

    fn at(day: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 3, day, 12, 0, 0).unwrap()
    }

    fn day(d: u32) -> NaiveDate {
        at(d).date_naive()
    }

    fn finding(cve: &str, severity: Severity, exploited: bool) -> Finding {
        merge(
            vec![Stored {
                advisory: Advisory {
                    id: cve.into(),
                    source: "cisco".into(),
                    cves: vec![cve.into()],
                    vendor: "Cisco".into(),
                    product: "IOS".into(),
                    affected_products: vec![],
                    title: "t".into(),
                    description: "d".into(),
                    severity: Some(severity),
                    cvss_score: None,
                    known_exploited: exploited,
                    mitigation: None,
                    published: None,
                    url: None,
                },
                first_seen: at(1),
            }],
            &HashMap::new(),
        )
        .remove(0)
    }

    fn accepted(until: u32, exploited: bool) -> Decision {
        Decision::new(
            Status::Accepted,
            Some("isolated"),
            Some(day(until)),
            exploited,
            at(1),
        )
        .unwrap()
    }

    fn decided(cve: &str, d: Decision) -> Decisions {
        HashMap::from([(cve.to_string(), d)])
    }

    #[test]
    fn status_names_round_trip() {
        for s in Status::ALL {
            assert_eq!(Status::parse(s.as_str()), Some(s));
        }
        assert_eq!(Status::parse("fixed"), None);
    }

    #[test]
    fn accepted_needs_a_reason_and_a_future_date() {
        let new = |status, reason, until: Option<u32>| {
            Decision::new(status, reason, until.map(day), false, at(5))
        };
        assert!(new(Status::Accepted, Some("why"), Some(6)).is_ok());
        assert!(new(Status::Accepted, None, Some(6)).is_err());
        assert!(new(Status::Accepted, Some("  "), Some(6)).is_err());
        assert!(new(Status::Accepted, Some("why"), None).is_err());
        assert!(new(Status::Accepted, Some("why"), Some(5)).is_err());
        assert!(new(Status::Patched, None, None).is_ok());
        assert!(new(Status::NotAffected, Some("why"), None).is_ok());
        assert!(new(Status::Patched, None, Some(6)).is_err());
        assert!(new(Status::Open, None, None).is_err());
    }

    #[test]
    fn acceptance_covers_its_last_day_then_expires() {
        let f = finding("CVE-2026-1", Severity::High, false);
        let d = decided("CVE-2026-1", accepted(10, false));
        assert_eq!(status_of(&d, &f, day(10)), Status::Accepted);
        assert!(expired(&d, std::slice::from_ref(&f), day(10)).is_empty());

        assert_eq!(status_of(&d, &f, day(11)), Status::Open);
        assert_eq!(
            expired(&d, std::slice::from_ref(&f), day(11)),
            vec![("CVE-2026-1", day(10))]
        );
    }

    #[test]
    fn accepted_finding_alerts_again_once_exploited() {
        let before = vec![finding("CVE-2026-1", Severity::High, false)];
        let after = vec![finding("CVE-2026-1", Severity::High, true)];
        let d = decided("CVE-2026-1", accepted(20, false));
        assert!(ends_if_exploited(&d, &before, day(2)).contains("CVE-2026-1"));

        let ch = changes(&before, &after);
        let a = alerts(&ch, &d, day(2));
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].0, ChangeKind::NowExploited);

        // Accepting it again, knowing it is exploited, holds until it expires.
        let d = decided("CVE-2026-1", accepted(20, true));
        assert_eq!(status_of(&d, &after[0], day(20)), Status::Accepted);
        assert!(ends_if_exploited(&d, &after, day(2)).is_empty());
        assert_eq!(status_of(&d, &after[0], day(21)), Status::Open);
    }

    #[test]
    fn raised_severity_alone_does_not_end_an_acceptance() {
        let before = vec![finding("CVE-2026-1", Severity::High, false)];
        let after = vec![finding("CVE-2026-1", Severity::Critical, false)];
        let ch = changes(&before, &after);
        assert_eq!(ch.len(), 1);
        assert!(alerts(&ch, &decided("CVE-2026-1", accepted(20, false)), day(2)).is_empty());
    }

    #[test]
    fn patched_and_not_affected_stay_quiet_even_if_exploited() {
        let before = vec![finding("CVE-2026-1", Severity::High, false)];
        let after = vec![finding("CVE-2026-1", Severity::Critical, true)];
        let ch = changes(&before, &after);
        assert_eq!(alerts(&ch, &Decisions::new(), day(2)).len(), 1);
        for s in [Status::Patched, Status::NotAffected] {
            let d = Decision::new(s, None, None, false, at(1)).unwrap();
            assert!(alerts(&ch, &decided("CVE-2026-1", d), day(28)).is_empty());
        }
    }

    #[test]
    fn digest_has_no_trace_of_a_reopened_acceptance() {
        let before = vec![finding("CVE-2026-1", Severity::High, false)];
        let after = vec![finding("CVE-2026-1", Severity::High, true)];
        let digest = |d: &Decisions| {
            let ch = alerts(&changes(&before, &after), d, day(2));
            let digest = Digest {
                date: day(2),
                changes: &ch,
                total_findings: 1,
                assets: None,
            };
            (digest.title(), digest.markdown(), digest.plain_text())
        };
        assert_eq!(
            digest(&decided("CVE-2026-1", accepted(20, false))),
            digest(&Decisions::new()),
            "the same alert as for a finding that was never triaged"
        );
    }

    #[test]
    fn describes_each_state() {
        assert_eq!(describe(None, false, day(1)), "Status: open (no decision)");
        let d = accepted(10, false);
        let text = |exploited, on| describe(Some(&d), exploited, day(on));
        assert!(text(false, 2).starts_with("Status: accepted until 2026-03-10\nReason: isolated"));
        assert!(text(false, 11).contains("expired after 2026-03-10"));
        assert!(text(true, 2).contains("known-exploited since"));
    }
}
