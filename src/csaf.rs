//! Parser for CSAF (Common Security Advisory Framework) documents.
//!
//! A CSAF document has three parts:
//!
//! - `document`: metadata about the advisory itself (title, publisher,
//!   tracking ID, release dates, references).
//! - `product_tree`: every product the advisory mentions, each with a
//!   `product_id`. Products sit in a tree of branches
//!   (vendor → product name → version), can be listed flat in
//!   `full_product_names`, or be built from `relationships` (e.g. "package X
//!   as part of platform Y").
//! - `vulnerabilities`: one entry per CVE, pointing back at products by
//!   `product_id` (which are affected, fixed, not affected), with scores and
//!   remediations.
//!
//! UniVM produces one [`Advisory`] per vulnerability, with product IDs
//! resolved to human-readable names. Both CSAF 2.0 (`scores`) and 2.1
//! (`metrics`) score layouts are supported.

use crate::model::{Advisory, Severity};
use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDate};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};

// ---------------------------------------------------------------------------
// Raw CSAF structures. Only fields UniVM uses are declared; serde ignores the
// rest. Required fields are the ones the CSAF schema itself requires, so a
// document that is not valid CSAF fails to parse.
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct Doc {
    document: DocMeta,
    #[serde(default)]
    product_tree: ProductTree,
    #[serde(default)]
    vulnerabilities: Vec<Vulnerability>,
}

#[derive(Deserialize)]
struct DocMeta {
    title: String,
    tracking: Tracking,
    #[serde(default)]
    references: Vec<Reference>,
    #[serde(default)]
    notes: Vec<Note>,
    aggregate_severity: Option<TextOnly>,
}

#[derive(Deserialize)]
struct Tracking {
    id: String,
    initial_release_date: String,
    current_release_date: String,
}

#[derive(Deserialize)]
struct Reference {
    category: Option<String>,
    url: String,
}

#[derive(Deserialize)]
struct Note {
    category: String,
    text: String,
}

#[derive(Deserialize)]
struct TextOnly {
    text: String,
}

#[derive(Deserialize, Default)]
struct ProductTree {
    #[serde(default)]
    branches: Vec<Branch>,
    #[serde(default)]
    full_product_names: Vec<FullProductName>,
    #[serde(default)]
    relationships: Vec<Relationship>,
}

#[derive(Deserialize)]
struct Branch {
    category: String,
    name: String,
    #[serde(default)]
    branches: Vec<Branch>,
    product: Option<FullProductName>,
}

#[derive(Deserialize)]
struct FullProductName {
    product_id: String,
    name: String,
}

#[derive(Deserialize)]
struct Relationship {
    /// The product being combined (e.g. the software).
    product_reference: String,
    full_product_name: FullProductName,
}

#[derive(Deserialize)]
struct Vulnerability {
    cve: Option<String>,
    title: Option<String>,
    #[serde(default)]
    notes: Vec<Note>,
    #[serde(default)]
    product_status: ProductStatus,
    /// CSAF 2.0
    #[serde(default)]
    scores: Vec<ScoreSet>,
    /// CSAF 2.1
    #[serde(default)]
    metrics: Vec<Metric>,
    #[serde(default)]
    remediations: Vec<Remediation>,
}

#[derive(Deserialize, Default)]
struct ProductStatus {
    #[serde(default)]
    known_affected: Vec<String>,
    #[serde(default)]
    first_affected: Vec<String>,
    #[serde(default)]
    last_affected: Vec<String>,
}

#[derive(Deserialize)]
struct ScoreSet {
    cvss_v3: Option<Cvss>,
    cvss_v4: Option<Cvss>,
    cvss_v2: Option<Cvss>,
}

#[derive(Deserialize)]
struct Metric {
    content: ScoreSet,
}

#[derive(Deserialize)]
struct Cvss {
    #[serde(rename = "baseScore")]
    base_score: f32,
}

#[derive(Deserialize)]
struct Remediation {
    category: Option<String>,
    details: String,
    url: Option<String>,
}

// ---------------------------------------------------------------------------

/// Information about each product, keyed by `product_id`.
struct ProductInfo {
    /// Full display name, e.g. "Cisco NX-OS Software 9.3(7)".
    name: String,
    /// The product line it belongs to, e.g. "Cisco NX-OS Software".
    family: String,
    /// The nearest `vendor` branch, e.g. "Schneider Electric".
    vendor: Option<String>,
}

/// Build a lookup from `product_id` to a readable name and product line.
///
/// Vendors structure the tree differently, so this is defensive:
/// - The product line is the nearest `product_name` branch, else the nearest
///   `product_family` branch, else the product's own name.
/// - Some vendors (Cisco) name leaf products by version only ("9.3(7)"); if
///   the leaf name doesn't mention its product line, the line is prefixed.
/// - Products built from `relationships` ("X installed on Y") belong to X's
///   product line and vendor.
fn index_products(tree: &ProductTree) -> HashMap<String, ProductInfo> {
    struct Ctx<'a> {
        name: Option<&'a str>,
        family: Option<&'a str>,
        vendor: Option<&'a str>,
    }
    fn walk<'a>(branch: &'a Branch, ctx: &Ctx<'a>, out: &mut HashMap<String, ProductInfo>) {
        let here = Ctx {
            name: if branch.category == "product_name" {
                Some(branch.name.trim())
            } else {
                ctx.name
            },
            family: if branch.category == "product_family" {
                Some(branch.name.trim())
            } else {
                ctx.family
            },
            vendor: if branch.category == "vendor" {
                Some(branch.name.trim())
            } else {
                ctx.vendor
            },
        };
        if let Some(p) = &branch.product {
            let leaf = p.name.trim();
            let line = here.name.or(here.family).unwrap_or(leaf);
            let mut full = if leaf.contains(line) {
                leaf.to_string()
            } else {
                format!("{line} {leaf}")
            };
            // Version ranges often live only in the branch name, not the
            // product name: Siemens "vers:intdot/<3.0.2", Fortinet
            // "FortiAnalyzer/>=8.0.0|<=8.0.2". Attach them so version
            // matching can use them.
            if branch.category == "product_version_range" {
                let range = branch.name.trim();
                let range = if range.starts_with("vers:") {
                    range
                } else {
                    range
                        .split_once('/')
                        .map(|(_, r)| r.trim())
                        .unwrap_or(range)
                };
                if !range.is_empty() && !full.contains(range) {
                    full = format!("{full} {range}");
                }
            }
            out.insert(
                p.product_id.clone(),
                ProductInfo {
                    name: full,
                    family: line.to_string(),
                    vendor: here.vendor.map(str::to_string),
                },
            );
        }
        for child in &branch.branches {
            walk(child, &here, out);
        }
    }

    let mut out = HashMap::new();
    let root = Ctx {
        name: None,
        family: None,
        vendor: None,
    };
    for b in &tree.branches {
        walk(b, &root, &mut out);
    }
    for p in &tree.full_product_names {
        out.entry(p.product_id.clone())
            .or_insert_with(|| ProductInfo {
                name: p.name.trim().to_string(),
                family: p.name.trim().to_string(),
                vendor: None,
            });
    }
    for r in &tree.relationships {
        let (family, vendor) = out
            .get(&r.product_reference)
            .map(|p| (p.family.clone(), p.vendor.clone()))
            .unwrap_or_else(|| (r.full_product_name.name.trim().to_string(), None));
        out.entry(r.full_product_name.product_id.clone())
            .or_insert_with(|| ProductInfo {
                name: r.full_product_name.name.trim().to_string(),
                family,
                vendor,
            });
    }
    out
}

/// How many product lines to name in the summary before "and N more".
const MAX_FAMILIES: usize = 3;

fn summarise(families: BTreeSet<String>) -> String {
    let n = families.len();
    let shown: Vec<String> = families.into_iter().take(MAX_FAMILIES).collect();
    if n > MAX_FAMILIES {
        format!("{} and {} more", shown.join(", "), n - MAX_FAMILIES)
    } else {
        shown.join(", ")
    }
}

/// Parse "2018-03-28T16:00:00Z" (or any RFC 3339 timestamp) to a date.
/// Some publishers (Fortinet) omit the timezone ("2026-12-09T00:00:00");
/// the date part is used then.
fn date_of(ts: &str) -> Option<NaiveDate> {
    let ts = ts.trim();
    DateTime::parse_from_rfc3339(ts)
        .ok()
        .map(|d| d.date_naive())
        .or_else(|| {
            ts.get(..10)
                .and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
        })
}

/// Map a CSAF `aggregate_severity` text to a severity, where it uses a
/// recognisable word. Vendors use their own scales ("Important", "Moderate").
fn severity_from_text(text: &str) -> Option<Severity> {
    match text.trim().to_ascii_lowercase().as_str() {
        "critical" => Some(Severity::Critical),
        "high" | "important" => Some(Severity::High),
        "medium" | "moderate" => Some(Severity::Medium),
        "low" => Some(Severity::Low),
        _ => None,
    }
}

const MAX_TEXT: usize = 2000;

/// Trim long free text so one verbose advisory doesn't flood an alert.
fn clip(s: &str) -> String {
    let s = s.trim();
    if s.chars().count() <= MAX_TEXT {
        s.to_string()
    } else {
        let cut: String = s.chars().take(MAX_TEXT).collect();
        format!("{cut}…")
    }
}

/// Parse one CSAF document into advisories, one per vulnerability.
///
/// `vendor` comes from the provider configuration when the publisher is the
/// vendor itself, so names stay consistent across sources ("Siemens" rather
/// than "Siemens ProductCERT"). Coordinators such as CISA publish advisories
/// for many vendors; pass `None` and the vendor is read from the product
/// tree of each vulnerability's affected products.
pub fn parse(json: &str, source: &str, vendor: Option<&str>) -> Result<Vec<Advisory>> {
    let doc: Doc = serde_json::from_str(json).context("document is not valid CSAF")?;
    let products = index_products(&doc.product_tree);

    let tracking_id = doc.document.tracking.id;
    let published = date_of(&doc.document.tracking.initial_release_date)
        .or_else(|| date_of(&doc.document.tracking.current_release_date));
    let url = doc
        .document
        .references
        .iter()
        .find(|r| r.category.as_deref() == Some("self"))
        .or_else(|| doc.document.references.first())
        .map(|r| r.url.clone());
    let doc_summary = doc
        .document
        .notes
        .iter()
        .find(|n| n.category == "summary" || n.category == "description")
        .map(|n| n.text.clone());
    let doc_severity = doc
        .document
        .aggregate_severity
        .as_ref()
        .and_then(|s| severity_from_text(&s.text));

    let mut out = Vec::new();
    for (i, v) in doc.vulnerabilities.into_iter().enumerate() {
        // Highest CVSS base score across all score sets. v4/v3 preferred; v2
        // only if nothing newer is present.
        let all_scores = v.scores.iter().chain(v.metrics.iter().map(|m| &m.content));
        let modern = all_scores
            .clone()
            .flat_map(|s| [s.cvss_v4.as_ref(), s.cvss_v3.as_ref()])
            .flatten()
            .map(|c| c.base_score)
            .reduce(f32::max);
        let cvss_score = modern.or_else(|| {
            all_scores
                .filter_map(|s| s.cvss_v2.as_ref())
                .map(|c| c.base_score)
                .reduce(f32::max)
        });
        let severity = cvss_score.and_then(Severity::from_cvss).or(doc_severity);

        // Resolve affected product IDs to names.
        let status = &v.product_status;
        let affected_ids = status
            .known_affected
            .iter()
            .chain(&status.first_affected)
            .chain(&status.last_affected);
        let mut names = BTreeSet::new();
        let mut families = BTreeSet::new();
        let mut tree_vendors: BTreeMap<String, usize> = BTreeMap::new();
        for id in affected_ids {
            match products.get(id) {
                Some(p) => {
                    names.insert(p.name.clone());
                    families.insert(p.family.clone());
                    if let Some(v) = &p.vendor {
                        *tree_vendors.entry(v.clone()).or_default() += 1;
                    }
                }
                None => {
                    names.insert(id.clone());
                }
            }
        }

        let description = v
            .notes
            .iter()
            .find(|n| n.category == "description")
            .or_else(|| v.notes.iter().find(|n| n.category == "summary"))
            .map(|n| n.text.clone())
            .or_else(|| doc_summary.clone())
            .unwrap_or_default();

        // Vendor fixes first, then mitigations and workarounds, then the rest
        // (e.g. "no fix planned", which is important to know too).
        let rank = |c: Option<&str>| match c {
            Some("vendor_fix") => 0,
            Some("mitigation") => 1,
            Some("workaround") => 2,
            _ => 3,
        };
        let mut rems: Vec<&Remediation> = v.remediations.iter().collect();
        rems.sort_by_key(|r| rank(r.category.as_deref()));
        let mut seen = BTreeSet::new();
        let mitigation_text: Vec<String> = rems
            .into_iter()
            .filter(|r| seen.insert(r.details.trim().to_string()))
            .map(|r| {
                let label = match r.category.as_deref() {
                    Some("vendor_fix") => "Fix: ",
                    Some("mitigation") => "Mitigation: ",
                    Some("workaround") => "Workaround: ",
                    Some("no_fix_planned") => "No fix planned: ",
                    Some("none_available") => "No fix available: ",
                    _ => "",
                };
                match &r.url {
                    Some(u) => format!("{label}{} ({u})", r.details.trim()),
                    None => format!("{label}{}", r.details.trim()),
                }
            })
            .collect();
        let mitigation = (!mitigation_text.is_empty()).then(|| clip(&mitigation_text.join("\n")));

        let id = match &v.cve {
            Some(cve) => format!("{tracking_id}/{cve}"),
            None => format!("{tracking_id}/{}", i + 1),
        };

        out.push(Advisory {
            id,
            source: source.to_string(),
            cves: v.cve.into_iter().collect(),
            vendor: match vendor {
                Some(v) => v.to_string(),
                // Most common vendor among the affected products.
                None => tree_vendors
                    .iter()
                    .max_by_key(|(_, n)| **n)
                    .map(|(v, _)| v.clone())
                    .or_else(|| products.values().find_map(|p| p.vendor.clone()))
                    .unwrap_or_else(|| "Unknown".into()),
            },
            product: summarise(families),
            affected_products: names.into_iter().collect(),
            title: v.title.unwrap_or_else(|| doc.document.title.clone()),
            description: clip(&description),
            severity,
            cvss_score,
            known_exploited: false,
            mitigation,
            published,
            url: url.clone(),
        });
    }
    Ok(merge_same_id(out))
}

/// Some vendors (Fortinet) repeat a CVE once per product within one
/// document. Records are stored by ID, so combine them instead of letting
/// one overwrite another: union of products, highest score, all fixes.
fn merge_same_id(advisories: Vec<Advisory>) -> Vec<Advisory> {
    let mut merged: Vec<Advisory> = Vec::new();
    for a in advisories {
        match merged.iter_mut().find(|m| m.id == a.id) {
            None => merged.push(a),
            Some(m) => {
                for p in a.affected_products {
                    if !m.affected_products.contains(&p) {
                        m.affected_products.push(p);
                    }
                }
                m.affected_products.sort();
                let mut lines: BTreeSet<String> =
                    m.product.split(", ").map(str::to_string).collect();
                lines.extend(a.product.split(", ").map(str::to_string));
                lines.retain(|l| !l.is_empty() && !l.contains(" more"));
                m.product = summarise(lines);
                if a.cvss_score > m.cvss_score {
                    m.cvss_score = a.cvss_score;
                }
                m.severity = m.severity.max(a.severity);
                if let Some(fix) = a.mitigation
                    && !m
                        .mitigation
                        .as_deref()
                        .is_some_and(|x| x.contains(fix.as_str()))
                {
                    m.mitigation = Some(clip(&match m.mitigation.take() {
                        Some(x) => format!("{x}\n{fix}"),
                        None => fix,
                    }));
                }
            }
        }
    }
    merged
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
    fn cisco_example() {
        let a = parse(
            &fixture("cisco-sa-20180328-smi2.json"),
            "cisco",
            Some("Cisco"),
        )
        .unwrap();
        assert_eq!(a.len(), 1);
        let a = &a[0];
        assert_eq!(a.id, "cisco-sa-20180328-smi2/CVE-2018-0171");
        assert_eq!(a.cves, vec!["CVE-2018-0171"]);
        assert_eq!(a.vendor, "Cisco");
        assert_eq!(a.cvss_score, Some(9.8));
        assert_eq!(a.severity, Some(Severity::Critical));
        assert!(a.is_actionable());
        assert_eq!(a.published, NaiveDate::from_ymd_opt(2018, 3, 28));
        // Hundreds of affected versions collapse into a short product summary.
        assert!(
            a.affected_products.len() > 100,
            "got {}",
            a.affected_products.len()
        );
        assert!(a.product.contains("IOS"), "product: {}", a.product);
        assert!(
            a.product.len() < 100,
            "product summary too long: {}",
            a.product
        );
        assert!(
            a.affected_products
                .iter()
                .any(|p| p == "Cisco IOS 12.2SE 12.2(55)SE")
        );
        assert!(a.description.contains("Smart Install"));
        assert!(a.mitigation.as_deref().unwrap().contains("no vstack"));
        assert!(a.url.as_deref().unwrap().contains("cisco-sa-20180328-smi2"));
    }

    #[test]
    fn cvss_from_csaf_2_0_scores() {
        let a = parse(&fixture("bsi-2022-0001.json"), "bsi", Some("BSI")).unwrap();
        assert_eq!(a[0].cvss_score, Some(6.1));
        assert_eq!(a[0].severity, Some(Severity::Medium));
        assert!(!a[0].is_actionable(), "medium severity is not reported");
        assert!(a[0].mitigation.as_deref().unwrap().starts_with("Fix: "));
    }

    #[test]
    fn cvss_from_csaf_2_1_metrics() {
        let a = parse(&fixture("bsi-2022-0001-csaf21.json"), "bsi", Some("BSI")).unwrap();
        assert_eq!(a[0].cvss_score, Some(6.1));
    }

    #[test]
    fn aggregate_severity_fallback_and_relationships() {
        // Red Hat example: no CVSS scores, "Critical" aggregate severity,
        // products defined via relationships, two vulnerabilities.
        let a = parse(&fixture("rhsa-2021_5186.json"), "redhat", Some("Red Hat")).unwrap();
        assert_eq!(a.len(), 2);
        for adv in &a {
            assert_eq!(adv.cvss_score, None);
            assert_eq!(adv.severity, Some(Severity::Critical));
            assert!(adv.url.as_deref().unwrap().contains("RHSA-2021:5186"));
        }
    }

    #[test]
    fn product_family_versions_and_relationships() {
        // Shaped like Cisco's real documents: versions under a product_family
        // branch, named by version only, plus an "installed on" relationship.
        let doc = r#"{
          "document": {"title": "T", "tracking": {"id": "cisco-sa-x",
            "initial_release_date": "2026-11-20T00:00:00Z", "current_release_date": "2026-11-21T00:00:00Z"}},
          "product_tree": {
            "branches": [{"category": "vendor", "name": "Cisco", "branches": [
              {"category": "product_family", "name": "Cisco NX-OS Software", "branches": [
                {"category": "product_version", "name": "9.3", "branches": [
                  {"category": "service_pack", "name": "9.3(7)", "product": {"product_id": "P1", "name": "9.3(7)"}}]}]},
              {"category": "product_family", "name": "Cisco IOS XR Software ",
                "product": {"product_id": "P2", "name": "Cisco IOS XR Software "}},
              {"category": "product_family", "name": "Cisco Nexus 9000 Series Switches",
                "product": {"product_id": "HW", "name": "Cisco Nexus 9000 Series Switches"}}]}],
            "relationships": [{"category": "installed_on", "product_reference": "P1",
              "relates_to_product_reference": "HW",
              "full_product_name": {"product_id": "P1-HW",
                "name": "Cisco NX-OS Software 9.3(7) when installed on Cisco Nexus 9000 Series Switches"}}]
          },
          "vulnerabilities": [{"cve": "CVE-2026-1", "product_status": {"known_affected": ["P1", "P2", "P1-HW"]}}]
        }"#;
        let a = &parse(doc, "cisco", Some("Cisco")).unwrap()[0];
        assert_eq!(
            a.affected_products,
            vec![
                "Cisco IOS XR Software",
                "Cisco NX-OS Software 9.3(7)",
                "Cisco NX-OS Software 9.3(7) when installed on Cisco Nexus 9000 Series Switches",
            ]
        );
        assert_eq!(a.product, "Cisco IOS XR Software, Cisco NX-OS Software");
    }

    #[test]
    fn summary_is_capped() {
        let f: BTreeSet<String> = ["A", "B", "C", "D", "E"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(summarise(f), "A, B, C and 2 more");
    }

    #[test]
    fn coordinator_document_vendor_from_tree() {
        // Real CISA ICS advisory (Schneider Electric), parsed without a fixed
        // vendor: the vendor comes from the product tree.
        let a = parse(&fixture("cisa-icsa-26-349-04.json"), "cisa-ics", None).unwrap();
        assert!(!a.is_empty());
        for adv in &a {
            assert_eq!(adv.vendor, "Schneider Electric");
            assert!(adv.id.starts_with("ICSA-26-349-04/"), "{}", adv.id);
            assert!(
                adv.affected_products.iter().any(|p| p.contains("Modicon")),
                "{:?}",
                adv.affected_products
            );
        }
        assert_eq!(a[0].severity, Some(Severity::Critical));
    }

    #[test]
    fn fortinet_repeated_cve_and_branch_ranges() {
        // Real Fortinet document: one CVE listed once per product, with the
        // affected ranges only in product_version_range branch names.
        let a = parse(
            &fixture("fortinet-fg-ir-26-292.json"),
            "fortinet",
            Some("Fortinet"),
        )
        .unwrap();
        assert_eq!(
            a.len(),
            1,
            "one record per CVE: {:?}",
            a.iter().map(|x| &x.id).collect::<Vec<_>>()
        );
        let a = &a[0];
        assert!(
            a.affected_products
                .contains(&"FortiAnalyzer >=8.0.0|<=8.0.2".to_string()),
            "{:?}",
            a.affected_products
        );
        assert!(
            a.affected_products
                .iter()
                .any(|p| p.starts_with("FortiManager Cloud"))
        );
        assert!(
            a.product.contains("FortiAnalyzer") && a.product.contains("FortiManager"),
            "{}",
            a.product
        );
        assert_eq!(a.severity, Some(Severity::High));
        assert!(a.mitigation.as_deref().unwrap().contains("FortiManager"));
        assert_eq!(
            a.published,
            NaiveDate::from_ymd_opt(2026, 12, 9),
            "timestamp without timezone"
        );
    }

    #[test]
    fn schneider_document() {
        let a = parse(
            &fixture("schneider-sevd-2026-341-01.json"),
            "schneider",
            Some("Schneider Electric"),
        )
        .unwrap();
        assert!(!a.is_empty());
        assert_eq!(a[0].vendor, "Schneider Electric");
        assert!(a[0].id.starts_with("SEVD-2026-341-01/"));
        assert_eq!(a[0].severity, Some(Severity::Critical));
    }

    #[test]
    fn rejects_non_csaf() {
        assert!(parse(r#"{"hello":"world"}"#, "x", Some("X")).is_err());
        assert!(parse("not json", "x", Some("X")).is_err());
    }

    #[test]
    fn severity_words() {
        assert_eq!(severity_from_text("Important"), Some(Severity::High));
        assert_eq!(severity_from_text(" CRITICAL "), Some(Severity::Critical));
        assert_eq!(severity_from_text("whatever"), None);
    }

    #[test]
    fn clip_long_text() {
        let long = "a".repeat(MAX_TEXT + 10);
        assert_eq!(clip(&long).chars().count(), MAX_TEXT + 1);
        assert_eq!(clip("  short "), "short");
    }
}
