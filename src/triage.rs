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
use crate::model::Severity;
use anyhow::{Result, bail};
use chrono::{DateTime, NaiveDate, Utc};
use std::collections::HashMap;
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

/// The facts about a finding that can end an acceptance.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Risk {
    pub exploited: bool,
    pub critical: bool,
}

impl Risk {
    pub fn of(f: &Finding) -> Self {
        Self {
            exploited: f.known_exploited,
            critical: f.severity == Some(Severity::Critical),
        }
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
    /// The same for Critical severity. `None` for decisions made before UniVM
    /// recorded it.
    pub critical_when_set: Option<bool>,
    pub decided_at: DateTime<Utc>,
}

/// Whether a decision still applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Holds,
    Expired,
    /// Accepted, then became known-exploited.
    NowExploited,
    /// Accepted, then its severity rose to Critical.
    NowCritical,
    /// Critical now, and accepted before UniVM recorded whether it was then.
    MaybeNowCritical,
}

/// Decisions by finding key.
pub type Decisions = HashMap<String, Decision>;

impl Decision {
    /// Check the rules for each status and build a decision.
    pub fn new(
        status: Status,
        reason: Option<&str>,
        expires: Option<NaiveDate>,
        risk: Risk,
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
            exploited_when_set: risk.exploited,
            critical_when_set: Some(risk.critical),
            decided_at: now,
        })
    }

    /// Only an acceptance can end by itself; other decisions hold until changed.
    pub fn standing(&self, risk: Risk, today: NaiveDate) -> Standing {
        if self.status != Status::Accepted {
            Standing::Holds
        } else if risk.exploited && !self.exploited_when_set {
            Standing::NowExploited
        } else if risk.critical && self.critical_when_set == Some(false) {
            Standing::NowCritical
        } else if self.expires.is_none_or(|d| today > d) {
            Standing::Expired
        } else if risk.critical && self.critical_when_set.is_none() {
            Standing::MaybeNowCritical
        } else {
            Standing::Holds
        }
    }
}

/// The status of a finding: its decision if that still holds, else open.
pub fn status_of(decisions: &Decisions, f: &Finding, today: NaiveDate) -> Status {
    match decisions.get(&f.key) {
        Some(d) if d.standing(Risk::of(f), today) == Standing::Holds => d.status,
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

/// What each accepted finding looked like before an update. The update must
/// report the changes that end an acceptance even where it would normally stay
/// silent: news from a source whose first import is a baseline, or a first
/// severity.
pub struct Watched(HashMap<String, (bool, Option<Severity>)>);

impl Watched {
    pub fn new(decisions: &Decisions, findings: &[Finding], today: NaiveDate) -> Self {
        Self(
            findings
                .iter()
                .filter(|f| status_of(decisions, f, today) == Status::Accepted)
                .map(|f| (f.key.clone(), (f.known_exploited, f.severity)))
                .collect(),
        )
    }

    /// Adjust the "before" snapshot so that comparing it with `after` shows
    /// those changes.
    pub fn restore(&self, before: &mut [Finding], after: &[Finding]) {
        if self.0.is_empty() {
            return;
        }
        let after: HashMap<&str, &Finding> = after.iter().map(|f| (f.key.as_str(), f)).collect();
        for f in before {
            let Some(&(exploited, severity)) = self.0.get(&f.key) else {
                continue;
            };
            f.known_exploited = exploited;
            let now_critical = after
                .get(f.key.as_str())
                .is_some_and(|a| Risk::of(a).critical);
            if now_critical && severity != Some(Severity::Critical) {
                // A finding without a severity can't count as raised, so
                // start it at the bottom of the scale.
                f.severity = severity.or(Some(Severity::None));
            }
        }
    }
}

/// Acceptances that ended without a change that alerts, as terminal messages:
/// expired ones, oldest first, then those to confirm after an upgrade.
pub fn reminders(decisions: &Decisions, findings: &[Finding], today: NaiveDate) -> Vec<String> {
    let mut expired: Vec<(NaiveDate, &str)> = Vec::new();
    let mut confirm: Vec<&str> = Vec::new();
    for f in findings {
        let Some(d) = decisions.get(&f.key) else {
            continue;
        };
        match (d.standing(Risk::of(f), today), d.expires) {
            (Standing::Expired, Some(last_day)) => expired.push((last_day, &f.key)),
            (Standing::MaybeNowCritical, _) => confirm.push(&f.key),
            _ => {}
        }
    }
    expired.sort();
    confirm.sort();
    let expired = expired
        .iter()
        .map(|(last_day, key)| (key, format!("expired after {last_day}")));
    let confirm = confirm
        .iter()
        .map(|key| (key, "may predate its Critical severity".to_string()));
    expired
        .chain(confirm)
        .map(|(key, why)| {
            format!("acceptance of {key} {why}; decide again with `univm triage {key}`")
        })
        .collect()
}

/// The status of a finding in words, for `univm triage`.
pub fn describe(decision: Option<&Decision>, risk: Risk, today: NaiveDate) -> String {
    let Some(d) = decision else {
        return "Status: open (no decision)".into();
    };
    let until = d.expires.map(|e| e.to_string()).unwrap_or_default();
    let mut out = match d.standing(risk, today) {
        Standing::Holds if d.expires.is_some() => format!("Status: {} until {until}", d.status),
        Standing::Holds => format!("Status: {}", d.status),
        Standing::Expired => format!("Status: open (acceptance expired after {until})"),
        Standing::NowExploited => "Status: open (known-exploited since it was accepted)".into(),
        Standing::NowCritical => "Status: open (rose to Critical since it was accepted)".into(),
        Standing::MaybeNowCritical => {
            "Status: open (Critical now, and may not have been when it was accepted)".into()
        }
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

    const EXPLOITED: Risk = Risk {
        exploited: true,
        critical: false,
    };
    const CRITICAL: Risk = Risk {
        exploited: false,
        critical: true,
    };

    fn accepted(until: u32, exploited: bool) -> Decision {
        accepted_at(
            until,
            Risk {
                exploited,
                critical: false,
            },
        )
    }

    fn accepted_at(until: u32, risk: Risk) -> Decision {
        Decision::new(
            Status::Accepted,
            Some("isolated"),
            Some(day(until)),
            risk,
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
            Decision::new(status, reason, until.map(day), Risk::default(), at(5))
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
        assert!(reminders(&d, std::slice::from_ref(&f), day(10)).is_empty());

        assert_eq!(status_of(&d, &f, day(11)), Status::Open);
        let r = reminders(&d, std::slice::from_ref(&f), day(11));
        assert_eq!(r.len(), 1);
        assert!(r[0].starts_with("acceptance of CVE-2026-1 expired after 2026-03-10"));
    }

    #[test]
    fn accepted_finding_alerts_again_once_exploited() {
        let before = vec![finding("CVE-2026-1", Severity::High, false)];
        let after = vec![finding("CVE-2026-1", Severity::High, true)];
        let d = decided("CVE-2026-1", accepted(20, false));

        let ch = changes(&before, &after);
        let a = alerts(&ch, &d, day(2));
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].0, ChangeKind::NowExploited);

        // Accepting it again, knowing it is exploited, holds until it expires.
        let d = decided("CVE-2026-1", accepted(20, true));
        assert_eq!(status_of(&d, &after[0], day(20)), Status::Accepted);
        assert_eq!(status_of(&d, &after[0], day(21)), Status::Open);
    }

    #[test]
    fn accepted_finding_reopens_when_it_rises_to_critical() {
        let before = vec![finding("CVE-2026-1", Severity::High, false)];
        let after = vec![finding("CVE-2026-1", Severity::Critical, false)];
        let d = decided("CVE-2026-1", accepted(20, false));
        assert_eq!(status_of(&d, &before[0], day(2)), Status::Accepted);
        assert_eq!(status_of(&d, &after[0], day(2)), Status::Open);
        let ch = changes(&before, &after);
        let a = alerts(&ch, &d, day(2));
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].0, ChangeKind::SeverityRaised);
        assert!(
            reminders(&d, &after, day(2)).is_empty(),
            "the alert is enough"
        );

        // Accepting it again, knowing it is Critical, holds until it expires.
        let d = decided("CVE-2026-1", accepted_at(20, CRITICAL));
        assert_eq!(status_of(&d, &after[0], day(20)), Status::Accepted);
        assert_eq!(status_of(&d, &after[0], day(21)), Status::Open);
    }

    #[test]
    fn a_rise_below_critical_does_not_end_an_acceptance() {
        let before = vec![finding("CVE-2026-1", Severity::Medium, false)];
        let after = vec![finding("CVE-2026-1", Severity::High, false)];
        let ch = changes(&before, &after);
        assert_eq!(ch.len(), 1);
        assert!(alerts(&ch, &decided("CVE-2026-1", accepted(20, false)), day(2)).is_empty());
    }

    #[test]
    fn decisions_from_before_the_upgrade_reopen_once_if_critical() {
        let old = Decision {
            critical_when_set: None,
            ..accepted(20, false)
        };
        let d = decided("CVE-2026-1", old);
        let high = [finding("CVE-2026-1", Severity::High, false)];
        assert_eq!(status_of(&d, &high[0], day(2)), Status::Accepted);
        assert!(reminders(&d, &high, day(2)).is_empty());

        let critical = [finding("CVE-2026-1", Severity::Critical, false)];
        assert_eq!(status_of(&d, &critical[0], day(2)), Status::Open);
        let r = reminders(&d, &critical, day(2));
        assert_eq!(r.len(), 1);
        assert!(r[0].contains("CVE-2026-1 may predate its Critical severity"));
    }

    #[test]
    fn watched_findings_alert_where_others_stay_silent() {
        let unscored = Finding {
            severity: None,
            ..finding("CVE-2026-1", Severity::Low, false)
        };
        let high = finding("CVE-2026-1", Severity::High, false);
        let critical = finding("CVE-2026-1", Severity::Critical, false);
        let exploited = finding("CVE-2026-1", Severity::High, true);
        let d = decided("CVE-2026-1", accepted(20, false));

        // (at the start, after the baseline import, at the end)
        let kinds = |d: &Decisions, start: &Finding, before: &Finding, after: &Finding| {
            let watched = Watched::new(d, std::slice::from_ref(start), day(2));
            let mut before = vec![before.clone()];
            let after = vec![after.clone()];
            watched.restore(&mut before, &after);
            changes(&before, &after)
                .iter()
                .map(|(k, _)| *k)
                .collect::<Vec<_>>()
        };
        let raised = [ChangeKind::SeverityRaised];
        assert_eq!(kinds(&d, &unscored, &unscored, &critical), raised);
        assert_eq!(kinds(&d, &high, &critical, &critical), raised);
        assert_eq!(
            kinds(&d, &high, &exploited, &exploited),
            [ChangeKind::NowExploited]
        );
        // A first severity below Critical ends nothing, so it isn't a change.
        assert!(kinds(&d, &unscored, &unscored, &high).is_empty());
        // Without a decision, all of it stays part of the baseline.
        let none = Decisions::new();
        assert!(kinds(&none, &unscored, &unscored, &critical).is_empty());
        assert!(kinds(&none, &high, &critical, &critical).is_empty());
        // Accepted as Critical: nothing new.
        let d = decided("CVE-2026-1", accepted_at(20, CRITICAL));
        assert!(kinds(&d, &critical, &critical, &critical).is_empty());
    }

    #[test]
    fn patched_and_not_affected_stay_quiet_even_if_exploited() {
        let before = vec![finding("CVE-2026-1", Severity::High, false)];
        let after = vec![finding("CVE-2026-1", Severity::Critical, true)];
        let ch = changes(&before, &after);
        assert_eq!(alerts(&ch, &Decisions::new(), day(2)).len(), 1);
        for s in [Status::Patched, Status::NotAffected] {
            let d = Decision::new(s, None, None, Risk::default(), at(1)).unwrap();
            assert!(alerts(&ch, &decided("CVE-2026-1", d), day(28)).is_empty());
        }
    }

    #[test]
    fn digest_has_no_trace_of_a_reopened_acceptance() {
        let before = vec![finding("CVE-2026-1", Severity::High, false)];
        for after in [
            vec![finding("CVE-2026-1", Severity::High, true)],
            vec![finding("CVE-2026-1", Severity::Critical, false)],
        ] {
            let digest = |d: &Decisions| {
                let ch = alerts(&changes(&before, &after), d, day(2));
                assert_eq!(ch.len(), 1);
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
    }

    #[test]
    fn describes_each_state() {
        assert_eq!(
            describe(None, Risk::default(), day(1)),
            "Status: open (no decision)"
        );
        let d = accepted(10, false);
        let text = |risk, on| describe(Some(&d), risk, day(on));
        assert!(
            text(Risk::default(), 2)
                .starts_with("Status: accepted until 2026-03-10\nReason: isolated")
        );
        assert!(text(Risk::default(), 11).contains("expired after 2026-03-10"));
        assert!(text(EXPLOITED, 2).contains("known-exploited since"));
        assert!(text(CRITICAL, 2).contains("rose to Critical since"));
    }
}
