//! Merging records from different sources into one finding per vulnerability.
//!
//! The same CVE often arrives from several places: Cisco's own advisory, and
//! CISA's Known Exploited Vulnerabilities list once attackers start using it.
//! Each source knows something the others don't (Cisco has the affected
//! versions and the fix; CISA knows it is being exploited), so the finding
//! combines them:
//!
//! | Field | Rule |
//! |---|---|
//! | severity, CVSS | highest reported |
//! | known exploited | true if any source says so |
//! | vendors | every vendor with its own advisory (a shared component like nginx can affect several) |
//! | product, description, fix, link | the vendor's own advisory if there is one |
//! | published, first seen | earliest |
//!
//! Records without a CVE can't be matched across sources and stay as their
//! own finding.

use crate::model::{Advisory, Severity};
use crate::store::Stored;
use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// Sources that aggregate other vendors' issues. A vendor's own advisory is
/// preferred over these for descriptive fields.
const AGGREGATORS: &[&str] = &["cisa-kev"];

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
    /// CVE ID, or "source/id" for records without one.
    pub key: String,
    /// Every vendor whose products are affected, e.g. ["Cisco", "Siemens"]
    /// for a bug in a component both ship.
    pub vendors: Vec<String>,
    pub product: String,
    pub affected_products: Vec<String>,
    pub title: String,
    pub description: String,
    pub severity: Option<Severity>,
    pub cvss_score: Option<f32>,
    pub known_exploited: bool,
    pub mitigation: Option<String>,
    pub published: Option<NaiveDate>,
    pub url: Option<String>,
    /// Every source that reported it, e.g. ["cisa-kev", "cisco"].
    pub sources: Vec<String>,
    /// Vendor advisory IDs, e.g. ["cisco-sa-nginx-nov-2026-e8jska2s"].
    pub advisory_ids: Vec<String>,
    pub first_seen: DateTime<Utc>,
}

impl Finding {
    pub fn has_vendor(&self, vendor: &str) -> bool {
        self.vendors.iter().any(|v| v.eq_ignore_ascii_case(vendor))
    }

    pub fn is_actionable(&self) -> bool {
        self.known_exploited || matches!(self.severity, Some(s) if s >= Severity::High)
    }
}

fn key_of(a: &Advisory) -> String {
    a.cves
        .first()
        .cloned()
        .unwrap_or_else(|| format!("{}/{}", a.source, a.id))
}

/// Merge stored records into findings, newest published first.
pub fn merge(records: Vec<Stored>) -> Vec<Finding> {
    let mut groups: BTreeMap<String, Vec<Stored>> = BTreeMap::new();
    for r in records {
        groups.entry(key_of(&r.advisory)).or_default().push(r);
    }

    let mut out: Vec<Finding> = groups
        .into_iter()
        .map(|(key, mut group)| {
            // Vendor advisories first, then aggregators; stable within each.
            group.sort_by_key(|r| {
                (
                    AGGREGATORS.contains(&r.advisory.source.as_str()),
                    r.advisory.source.clone(),
                )
            });
            let primary = &group[0].advisory;
            let is_vendor_record = |r: &&Stored| !AGGREGATORS.contains(&r.advisory.source.as_str());
            let has_vendor_record = group.iter().any(|r| is_vendor_record(&r));

            // Vendors: from vendor advisories; from aggregators only if no
            // vendor advisory exists (KEV's vendor naming differs).
            let vendors: BTreeSet<String> = group
                .iter()
                .filter(|r| !has_vendor_record || is_vendor_record(r))
                .map(|r| r.advisory.vendor.clone())
                .collect();
            let product = group
                .iter()
                .map(|r| r.advisory.product.trim())
                .find(|p| !p.is_empty())
                .unwrap_or("(not listed)")
                .to_string();

            let severity = group.iter().filter_map(|r| r.advisory.severity).max();
            let cvss_score = group
                .iter()
                .filter_map(|r| r.advisory.cvss_score)
                .reduce(f32::max);
            let known_exploited = group.iter().any(|r| r.advisory.known_exploited);
            let published = group.iter().filter_map(|r| r.advisory.published).min();
            let first_seen = group
                .iter()
                .map(|r| r.first_seen)
                .min()
                .expect("group is never empty");
            let mitigation = group.iter().find_map(|r| r.advisory.mitigation.clone());
            let url = group.iter().find_map(|r| r.advisory.url.clone());

            let sources: BTreeSet<String> =
                group.iter().map(|r| r.advisory.source.clone()).collect();
            let advisory_ids: BTreeSet<String> = group
                .iter()
                .filter(is_vendor_record)
                .map(|r| {
                    r.advisory
                        .id
                        .split('/')
                        .next()
                        .unwrap_or(&r.advisory.id)
                        .to_string()
                })
                .collect();
            let affected: BTreeSet<String> = group
                .iter()
                .flat_map(|r| r.advisory.affected_products.iter().cloned())
                .collect();

            Finding {
                key,
                vendors: vendors.into_iter().collect(),
                product,
                affected_products: affected.into_iter().collect(),
                title: primary.title.clone(),
                description: primary.description.clone(),
                severity,
                cvss_score,
                known_exploited,
                mitigation,
                published,
                url,
                sources: sources.into_iter().collect(),
                advisory_ids: advisory_ids.into_iter().collect(),
                first_seen,
            }
        })
        .collect();

    out.sort_by(|a, b| {
        b.published
            .cmp(&a.published)
            .then_with(|| a.key.cmp(&b.key))
    });
    out
}

/// Why a finding is worth reporting after an update.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Seen for the first time.
    New,
    /// Already known, but now reported as exploited in the wild.
    NowExploited,
    /// Already known, but its severity went up.
    SeverityRaised,
}

/// Compare findings before and after an update and return the actionable
/// ones that need attention, most urgent first.
pub fn changes<'a>(before: &[Finding], after: &'a [Finding]) -> Vec<(ChangeKind, &'a Finding)> {
    let old: BTreeMap<&str, &Finding> = before.iter().map(|f| (f.key.as_str(), f)).collect();
    let mut out: Vec<(ChangeKind, &Finding)> = after
        .iter()
        .filter(|f| f.is_actionable())
        .filter_map(|f| {
            let kind = match old.get(f.key.as_str()) {
                None => ChangeKind::New,
                Some(o) if f.known_exploited && !o.known_exploited => ChangeKind::NowExploited,
                Some(o) if f.severity > o.severity => ChangeKind::SeverityRaised,
                Some(_) => return None,
            };
            Some((kind, f))
        })
        .collect();
    // Exploited first, then by severity, then newest.
    out.sort_by(|(_, a), (_, b)| {
        b.known_exploited
            .cmp(&a.known_exploited)
            .then(b.severity.cmp(&a.severity))
            .then(b.published.cmp(&a.published))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn rec(source: &str, id: &str, cve: Option<&str>) -> Stored {
        Stored {
            advisory: Advisory {
                id: id.into(),
                source: source.into(),
                cves: cve.map(|c| vec![c.to_string()]).unwrap_or_default(),
                vendor: "Cisco".into(),
                product: format!("{source} product"),
                affected_products: vec![format!("{source} 1.0")],
                title: format!("{source} title"),
                description: format!("{source} description"),
                severity: None,
                cvss_score: None,
                known_exploited: false,
                mitigation: None,
                published: None,
                url: None,
            },
            first_seen: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        }
    }

    fn kev_and_cisco() -> Vec<Stored> {
        let mut kev = rec("cisa-kev", "CVE-2026-1", Some("CVE-2026-1"));
        kev.advisory.known_exploited = true;
        kev.advisory.mitigation = Some("Apply vendor fix".into());
        kev.advisory.published = NaiveDate::from_ymd_opt(2026, 1, 20);
        kev.first_seen = Utc.with_ymd_and_hms(2026, 1, 20, 0, 0, 0).unwrap();

        let mut cisco = rec("cisco", "cisco-sa-x/CVE-2026-1", Some("CVE-2026-1"));
        cisco.advisory.severity = Some(Severity::High);
        cisco.advisory.cvss_score = Some(8.6);
        cisco.advisory.mitigation = Some("Fix: upgrade to 9.3(14)".into());
        cisco.advisory.published = NaiveDate::from_ymd_opt(2026, 1, 10);
        vec![kev, cisco]
    }

    #[test]
    fn same_cve_from_two_sources_becomes_one_finding() {
        let f = merge(kev_and_cisco());
        assert_eq!(f.len(), 1);
        let f = &f[0];
        assert_eq!(f.key, "CVE-2026-1");
        assert!(f.known_exploited, "exploited status comes from KEV");
        assert_eq!(
            f.severity,
            Some(Severity::High),
            "severity comes from Cisco"
        );
        assert_eq!(f.cvss_score, Some(8.6));
        assert_eq!(
            f.product, "cisco product",
            "vendor advisory preferred over KEV"
        );
        assert_eq!(f.mitigation.as_deref(), Some("Fix: upgrade to 9.3(14)"));
        assert_eq!(
            f.published,
            NaiveDate::from_ymd_opt(2026, 1, 10),
            "earliest date"
        );
        assert_eq!(f.sources, vec!["cisa-kev", "cisco"]);
        assert_eq!(f.vendors, vec!["Cisco"]);
        assert_eq!(f.advisory_ids, vec!["cisco-sa-x"]);
        assert_eq!(f.affected_products, vec!["cisa-kev 1.0", "cisco 1.0"]);
        assert_eq!(
            f.first_seen,
            Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap()
        );
    }

    #[test]
    fn shared_component_keeps_every_vendor() {
        // nginx CVE reported by both Cisco and Siemens, and by KEV as "F5".
        let mut cisco = rec("cisco", "cisco-sa-nginx/CVE-2026-5", Some("CVE-2026-5"));
        let mut siemens = rec("siemens", "SSA-1/CVE-2026-5", Some("CVE-2026-5"));
        let mut kev = rec("cisa-kev", "CVE-2026-5", Some("CVE-2026-5"));
        siemens.advisory.vendor = "Siemens".into();
        kev.advisory.vendor = "F5".into();
        cisco.advisory.product = "".into();
        kev.advisory.known_exploited = true;
        let f = &merge(vec![kev, siemens, cisco])[0];
        assert_eq!(
            f.vendors,
            vec!["Cisco", "Siemens"],
            "KEV's vendor name is not added"
        );
        assert!(f.has_vendor("siemens"));
        assert_eq!(f.product, "siemens product", "first non-empty product");
        assert_eq!(f.advisory_ids, vec!["SSA-1", "cisco-sa-nginx"]);
    }

    #[test]
    fn kev_only_finding_uses_kev_vendor() {
        let f = &merge(vec![rec("cisa-kev", "CVE-2026-7", Some("CVE-2026-7"))])[0];
        assert_eq!(f.vendors, vec!["Cisco"]);
    }

    #[test]
    fn records_without_cve_stay_separate() {
        let f = merge(vec![rec("cisco", "a/1", None), rec("siemens", "b/1", None)]);
        assert_eq!(f.len(), 2);
    }

    #[test]
    fn detects_new_and_escalated() {
        // Before: Cisco reported CVE-2026-1 as High; CVE-2026-2 was Medium.
        let mut cisco = kev_and_cisco().remove(1);
        let mut medium = rec("cisco", "cisco-sa-y/CVE-2026-2", Some("CVE-2026-2"));
        medium.advisory.severity = Some(Severity::Medium);
        let before = merge(vec![cisco.clone(), medium.clone()]);
        assert!(
            changes(&[], &before)
                .iter()
                .all(|(k, _)| *k == ChangeKind::New)
        );

        // After: KEV adds CVE-2026-1, Cisco raises CVE-2026-2 to Critical,
        // and a brand-new Critical CVE-2026-3 appears.
        let kev = kev_and_cisco().remove(0);
        medium.advisory.severity = Some(Severity::Critical);
        let mut new = rec("siemens", "SSA-1/CVE-2026-3", Some("CVE-2026-3"));
        new.advisory.severity = Some(Severity::Critical);
        cisco.advisory.description = "unchanged in substance".into();
        let after = merge(vec![cisco, kev, medium, new]);

        let ch: Vec<(ChangeKind, &str)> = changes(&before, &after)
            .iter()
            .map(|(k, f)| (*k, f.key.as_str()))
            .collect();
        assert_eq!(
            ch,
            vec![
                (ChangeKind::NowExploited, "CVE-2026-1"),
                (ChangeKind::SeverityRaised, "CVE-2026-2"),
                (ChangeKind::New, "CVE-2026-3"),
            ]
        );
    }

    #[test]
    fn nothing_reported_when_nothing_changed() {
        let f = merge(kev_and_cisco());
        assert!(changes(&f, &f).is_empty());
    }

    #[test]
    fn non_actionable_new_findings_are_not_reported() {
        let mut low = rec("cisco", "a/CVE-2026-9", Some("CVE-2026-9"));
        low.advisory.severity = Some(Severity::Low);
        assert!(changes(&[], &merge(vec![low])).is_empty());
    }
}
