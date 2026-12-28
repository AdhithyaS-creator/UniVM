//! Asset inventory and matching: which findings affect equipment you own.
//!
//! An inventory is a TOML file listing assets (vendor, product, optional
//! order numbers and version). Each finding's affected-product names are
//! compared with each asset in three layers:
//!
//! 1. **Exact**: one of the asset's identifiers (e.g. a Siemens order number
//!    like `6ES7518-4AX00-1AB0`) appears in the vendor's product name.
//!    If the asset has identifiers and the product name carries a
//!    *different* order number, it is a different hardware variant: no match.
//! 2. **Likely**: same vendor, and after removing filler words and the vendor
//!    name, one product name's words are all contained in the other's. This
//!    covers both a specific advisory entry ("SCALANCE XR552-12M (…)") and a
//!    generic one ("Windows" for an asset "Windows Server 2022").
//! 3. **Version**: if the asset's version is known, version conditions in the
//!    vendor's naming are checked: Siemens-style ranges (`< V4.2`,
//!    `>= V3.1.7`, `V3.20 < V3.20.17.1`, `All versions`) and Cisco-style
//!    explicit versions (`Cisco IOS XE Software 16.7.1`). Matches where the
//!    asset's version is clearly not affected are dropped; anything that
//!    can't be decided is kept and marked for manual confirmation.
//!
//! Matching is deliberately conservative about what it drops and honest
//! about what it isn't sure of: a "Likely" match or an "Unknown" version is a
//! prompt to check, not a verdict.

use crate::findings::Finding;
use crate::priority::{self, Criticality, Level};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Inventory {
    #[serde(default)]
    pub organisation: Organisation,
    #[serde(rename = "asset", default)]
    pub assets: Vec<Asset>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Organisation {
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub name: String,
    pub vendor: String,
    pub product: String,
    /// Exact identifiers such as Siemens order numbers (MLFB).
    #[serde(default)]
    pub ids: Vec<String>,
    pub version: Option<String>,
    pub location: Option<String>,
    /// Missing counts as medium, and priority reasons say so.
    pub criticality: Option<Criticality>,
}

impl Inventory {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("in {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let inv: Inventory =
            toml::from_str(text).context("inventory is not valid TOML in the expected format")?;
        let mut names = BTreeSet::new();
        for a in &inv.assets {
            if a.name.trim().is_empty() || a.vendor.trim().is_empty() || a.product.trim().is_empty()
            {
                bail!("every asset needs a name, vendor and product");
            }
            if !names.insert(a.name.trim().to_lowercase()) {
                bail!("duplicate asset name {:?}", a.name);
            }
        }
        Ok(inv)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Likely,
    Exact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionStatus {
    /// The asset's version falls in an affected range or is listed.
    Affected,
    /// No version given, or the naming has no usable version information.
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct Match {
    pub asset: String,
    pub finding: String,
    pub confidence: Confidence,
    pub version: VersionStatus,
    /// The vendor's product name that matched.
    pub product: String,
    /// How urgent the finding is on this asset, and why.
    pub level: Level,
    pub reason: String,
}

// --- text helpers --------------------------------------------------------------

const STOPWORDS: &[&str] = &[
    "a",
    "an",
    "and",
    "the",
    "of",
    "for",
    "on",
    "with",
    "when",
    "installed",
    "software",
    "series",
    "family",
    "all",
    "versions",
    "version",
    "products",
    "product",
    "multiple",
    "devices",
    "device",
];

fn tokens(s: &str) -> Vec<String> {
    s.split(|c: char| !(c.is_alphanumeric() || "-./".contains(c)))
        .map(|t| t.trim_matches(|c: char| "-./".contains(c)).to_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

/// Words that identify a product: no filler words, no vendor name, no
/// version expressions (anything after a comparison operator, or tokens that
/// look like versions such as `V3.1.7`, `16.7.1a`, `9.3(7)`).
fn product_words(s: &str, vendor: &str) -> BTreeSet<String> {
    let vendor_words: BTreeSet<String> = tokens(vendor).into_iter().collect();
    // Cut at the first version condition: "<", ">", "=" or "vers:".
    let cut = s.find(['<', '>', '=']).unwrap_or(s.len());
    let cut = s[..cut].find("vers:").unwrap_or(cut);
    tokens(&s[..cut])
        .into_iter()
        .filter(|t| {
            !STOPWORDS.contains(&t.as_str()) && !vendor_words.contains(t) && !looks_like_version(t)
        })
        .collect()
}

fn looks_like_version(t: &str) -> bool {
    let t = t.strip_prefix('v').unwrap_or(t);
    t.starts_with(|c: char| c.is_ascii_digit()) && t.contains('.')
}

/// Siemens order numbers (MLFB), e.g. 6ES7518-4AX00-1AB0, 6GK5552-0AA00-2AR2.
fn order_numbers(s: &str) -> Vec<String> {
    tokens(s)
        .into_iter()
        .filter(|t| {
            let parts: Vec<&str> = t.split('-').collect();
            parts.len() == 3
                && parts[0].len() == 7
                && parts[1].len() == 5
                && parts[2].len() == 4
                && parts[0].starts_with(|c: char| c.is_ascii_digit())
                && parts
                    .iter()
                    .all(|p| p.chars().all(|c| c.is_ascii_alphanumeric()))
        })
        .collect()
}

// --- versions -------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum Seg {
    Num(u64),
    Alpha(String),
}

/// Split "3.1.7", "V17 Update 9", "16.7.1a", "9.3(7a)" into comparable parts.
/// Separator words ("Update", "SP") are dropped: "17 Update 9" -> [17, 9].
fn segments(v: &str) -> Vec<Seg> {
    let v = v.trim().to_lowercase();
    let v = v.strip_prefix('v').unwrap_or(&v);
    let mut raw: Vec<String> = Vec::new();
    let mut cur = String::new();
    for c in v.chars() {
        let same_kind = cur
            .chars()
            .next_back()
            .is_none_or(|p| p.is_ascii_digit() == c.is_ascii_digit());
        if c.is_ascii_alphanumeric() && same_kind {
            cur.push(c);
        } else {
            if !cur.is_empty() {
                raw.push(std::mem::take(&mut cur));
            }
            if c.is_ascii_alphanumeric() {
                cur.push(c);
            }
        }
    }
    if !cur.is_empty() {
        raw.push(cur);
    }
    raw.into_iter()
        .filter(|s| s != "update" && s != "sp")
        .map(|s| match s.parse() {
            Ok(n) => Seg::Num(n),
            Err(_) => Seg::Alpha(s),
        })
        .collect()
}

/// Compare versions segment by segment; missing numeric parts count as 0
/// ("4.2" == "4.2.0"), and a letter suffix sorts after the plain release.
fn cmp_versions(a: &str, b: &str) -> Ordering {
    let (a, b) = (segments(a), segments(b));
    for i in 0..a.len().max(b.len()) {
        let ord = match (a.get(i), b.get(i)) {
            (Some(Seg::Num(x)), Some(Seg::Num(y))) => x.cmp(y),
            (Some(Seg::Alpha(x)), Some(Seg::Alpha(y))) => x.cmp(y),
            (Some(Seg::Alpha(_)), Some(Seg::Num(_))) => Ordering::Less,
            (Some(Seg::Num(_)), Some(Seg::Alpha(_))) => Ordering::Greater,
            (Some(Seg::Num(x)), None) => x.cmp(&0),
            (None, Some(Seg::Num(y))) => 0.cmp(y),
            (Some(Seg::Alpha(_)), None) => Ordering::Greater,
            (None, Some(Seg::Alpha(_))) => Ordering::Less,
            (None, None) => Ordering::Equal,
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

fn same_version(a: &str, b: &str) -> bool {
    segments(a) == segments(b)
}

/// What one vendor product name says about a given asset version.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Affected,
    NotAffected,
    Unknown,
}

/// One version constraint, e.g. `< 4.2` or `= 16.7.1`.
#[derive(Debug, Clone, PartialEq)]
enum Bound {
    Lt(String),
    Le(String),
    Gt(String),
    Ge(String),
    Eq(String),
}

fn version_like(w: &str) -> bool {
    let w = w.trim_start_matches(['v', 'V']);
    w.starts_with(|c: char| c.is_ascii_digit())
}

/// Parse comparator lists such as `<4.2`, `>=10.97|<=10.97.2`,
/// `< V17 Update 9` or `>= V3.1.7`. Parts are separated by `|` or `,`.
fn parse_bounds(expr: &str) -> Vec<Bound> {
    let mut out = Vec::new();
    for part in expr.split(['|', ',']) {
        let part = part.trim();
        let (op, rest) = [
            ("<=", 0),
            (">=", 1),
            ("!=", 2),
            ("<", 3),
            (">", 4),
            ("=", 5),
        ]
        .iter()
        .find_map(|(op, k)| part.strip_prefix(op).map(|r| (*k, r)))
        .unwrap_or((6, part));
        let mut words = rest.split_whitespace();
        let Some(first) = words.next() else { continue };
        if !version_like(first) {
            continue;
        }
        let mut v = first.to_string();
        // "< V17 Update 9", "< V2.0 SP1"
        if let (Some(w), Some(n)) = (words.next(), words.next())
            && matches!(w.to_lowercase().as_str(), "update" | "sp")
            && n.chars().all(|c| c.is_ascii_digit())
        {
            v = format!("{v} {w} {n}");
        }
        out.push(match op {
            0 => Bound::Le(v),
            1 => Bound::Ge(v),
            2 => continue, // "!=" exclusions are rare; ignore
            3 => Bound::Lt(v),
            4 => Bound::Gt(v),
            _ => Bound::Eq(v),
        });
    }
    out
}

/// Does `version` fall in the ranges described by `bounds`?
///
/// Follows the VERS idea: a lower bound followed by an upper bound forms one
/// interval; a lone upper bound is open below, a lone lower bound open
/// above; `=` is an exact version. Matching any interval means affected.
fn in_bounds(version: &str, bounds: &[Bound]) -> bool {
    let cmp = |b: &str| cmp_versions(version, b);
    let lower_ok = |b: &Bound| match b {
        Bound::Gt(x) => cmp(x) == Ordering::Greater,
        Bound::Ge(x) => cmp(x) != Ordering::Less,
        _ => true,
    };
    let upper_ok = |b: &Bound| match b {
        Bound::Lt(x) => cmp(x) == Ordering::Less,
        Bound::Le(x) => cmp(x) != Ordering::Greater,
        _ => true,
    };
    let mut i = 0;
    while i < bounds.len() {
        match &bounds[i] {
            Bound::Eq(x) => {
                if same_version(version, x) {
                    return true;
                }
                i += 1;
            }
            lo @ (Bound::Gt(_) | Bound::Ge(_)) => {
                if let Some(hi @ (Bound::Lt(_) | Bound::Le(_))) = bounds.get(i + 1) {
                    if lower_ok(lo) && upper_ok(hi) {
                        return true;
                    }
                    i += 2;
                } else {
                    if lower_ok(lo) {
                        return true;
                    }
                    i += 1;
                }
            }
            hi => {
                if upper_ok(hi) {
                    return true;
                }
                i += 1;
            }
        }
    }
    false
}

/// Interpret version information in a vendor product name for `version`.
///
/// Handles the notations seen in real advisories:
/// - "All versions", `vers:all/*`
/// - VERS (`vers:intdot/<4.2`, `vers:intdot/>=7.80|<11.0`)
/// - "Versions prior to 2.36.3", "before 1.2"
/// - ranges "versions 13.8.1 – 13.8.2"
/// - comparators (`< V4.2`, `>= V3.1.7`, `: <=10.97.3`,
///   `>=10.97|<=10.97.2`, `< V17 Update 9`), including Siemens branch
///   prefixes ("WinCC OA V3.20 < V3.20.17.1" covers only 3.20.x)
/// - explicit versions (Cisco "IOS XE Software 16.7.1"), with "11.1 All"
///   meaning the whole 11.1 branch
fn version_verdict(name: &str, asset_product: &str, version: &str) -> Verdict {
    let lower = name.to_lowercase();
    let verdict = |hit: bool| {
        if hit {
            Verdict::Affected
        } else {
            Verdict::NotAffected
        }
    };

    if lower.contains("all versions") || lower.contains("vers:all/") || lower.contains("vers:*/") {
        return Verdict::Affected;
    }

    // VERS: "vers:<scheme>/<constraints>"
    if let Some(pos) = lower.find("vers:") {
        let rest = &name[pos + 5..];
        if let Some(slash) = rest.find('/') {
            let expr = rest[slash + 1..].split_whitespace().next().unwrap_or("");
            let bounds = parse_bounds(expr);
            if !bounds.is_empty() {
                return verdict(in_bounds(version, &bounds));
            }
        }
        return Verdict::Unknown;
    }

    let words: Vec<&str> = name.split_whitespace().collect();

    // "prior to X" / "before X"
    for (i, w) in words.iter().enumerate() {
        let w = w.to_lowercase();
        let next = if w == "prior"
            && words
                .get(i + 1)
                .is_some_and(|t| t.eq_ignore_ascii_case("to"))
        {
            words.get(i + 2)
        } else if w == "before" {
            words.get(i + 1)
        } else {
            None
        };
        if let Some(v) = next.filter(|v| version_like(v)) {
            return verdict(
                cmp_versions(version, v.trim_end_matches([',', ')'])) == Ordering::Less,
            );
        }
    }

    // "v2.3 and earlier", "V1.15 and before", "4.0 or later" (Moxa and others)
    for i in 0..words.len().saturating_sub(2) {
        let (v, conj, dir) = (
            words[i],
            words[i + 1].to_lowercase(),
            words[i + 2].to_lowercase(),
        );
        let dir = dir.trim_end_matches([',', '.', ')']);
        if !version_like(v) || !(conj == "and" || conj == "or") {
            continue;
        }
        if matches!(dir, "earlier" | "before" | "prior" | "older" | "below") {
            return verdict(cmp_versions(version, v) != Ordering::Greater);
        }
        if matches!(dir, "later" | "after" | "above" | "higher" | "newer") {
            return verdict(cmp_versions(version, v) != Ordering::Less);
        }
    }

    // Ranges "13.8.1 – 13.8.2", "1.0 - 2.0", "1.0 to 2.0"
    for i in 1..words.len().saturating_sub(1) {
        if matches!(words[i], "–" | "-" | "—" | "to")
            && version_like(words[i - 1])
            && version_like(words[i + 1])
        {
            let (lo, hi) = (words[i - 1], words[i + 1].trim_end_matches([',', ')']));
            return verdict(
                cmp_versions(version, lo) != Ordering::Less
                    && cmp_versions(version, hi) != Ordering::Greater,
            );
        }
    }

    // Comparators anywhere in the name.
    if let Some(pos) = name.find(['<', '>']) {
        let (before, expr) = name.split_at(pos);
        // A branch prefix like "SIMATIC WinCC OA V3.20 < V3.20.17.1" means the
        // entry only covers 3.20.x.
        if let Some(branch) = before
            .split_whitespace()
            .last()
            .filter(|t| looks_like_version(&t.to_lowercase()))
        {
            let b = segments(branch);
            let v = segments(version);
            if v.len() < b.len() || v[..b.len()] != b[..] {
                return Verdict::NotAffected;
            }
        }
        let bounds = parse_bounds(expr);
        if !bounds.is_empty() {
            return verdict(in_bounds(version, &bounds));
        }
        return Verdict::Unknown;
    }

    // Explicit versions in the name, e.g. Cisco "Cisco IOS XE Software 16.7.1"
    // or "NX-OS Software 10.6(3) when installed on …". Words that are part of
    // the asset's own product name are ignored.
    let own: BTreeSet<String> = asset_product
        .split_whitespace()
        .map(str::to_lowercase)
        .collect();
    let listed: Vec<String> = words
        .iter()
        .map(|w| w.trim_start_matches('(').trim_end_matches([',', ':']))
        .filter(|w| {
            w.starts_with(|c: char| c.is_ascii_digit()) && (w.contains('.') || w.contains('('))
        })
        .filter(|w| !own.contains(&w.to_lowercase()))
        .map(str::to_string)
        .collect();
    if listed.is_empty() {
        return Verdict::Unknown;
    }
    // "(10.2 All, 11.1 All)": each listed version stands for its whole branch.
    let branches = lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|w| w == "all");
    verdict(listed.iter().any(|l| {
        if branches {
            let (b, v) = (segments(l), segments(version));
            v.len() >= b.len() && v[..b.len()] == b[..]
        } else {
            same_version(l, version)
        }
    }))
}

// --- matching --------------------------------------------------------------------

fn vendor_matches(asset: &Asset, f: &Finding) -> bool {
    f.vendors
        .iter()
        .any(|v| v.eq_ignore_ascii_case(asset.vendor.trim()))
}

/// How one vendor product name relates to an asset, ignoring versions.
fn product_match(asset: &Asset, name: &str) -> Option<Confidence> {
    let ids_in_name = order_numbers(name);
    let asset_ids: Vec<String> = asset.ids.iter().map(|i| i.trim().to_lowercase()).collect();
    if !asset_ids.is_empty() {
        if ids_in_name.iter().any(|i| asset_ids.contains(i)) {
            return Some(Confidence::Exact);
        }
        if !ids_in_name.is_empty() {
            // Same family, different hardware variant.
            return None;
        }
    }
    let a = product_words(&asset.product, &asset.vendor);
    let p = product_words(name, &asset.vendor);
    let meaningful = |s: &BTreeSet<String>| {
        s.iter()
            .any(|t| t.len() >= 3 || t.chars().any(|c| c.is_ascii_digit()))
    };
    if a.is_empty() || p.is_empty() || !meaningful(&a) || !meaningful(&p) {
        return None;
    }
    (a.is_subset(&p) || p.is_subset(&a)).then_some(Confidence::Likely)
}

/// Find every (asset, finding) pair that matches: assets in inventory order,
/// and each asset's findings most urgent first.
pub fn match_findings(inv: &Inventory, findings: &[Finding]) -> Vec<Match> {
    let mut out = Vec::new();
    for asset in &inv.assets {
        let mut mine: Vec<(Match, &Finding)> = Vec::new();
        for f in findings.iter().filter(|f| vendor_matches(asset, f)) {
            // Candidate product names: affected products, else the summary.
            let names: Vec<&str> = if f.affected_products.is_empty() {
                vec![f.product.as_str()]
            } else {
                f.affected_products.iter().map(String::as_str).collect()
            };
            let hits: Vec<(&str, Confidence)> = names
                .iter()
                .filter_map(|n| product_match(asset, n).map(|c| (*n, c)))
                .collect();
            if hits.is_empty() {
                continue;
            }
            let confidence = hits.iter().map(|(_, c)| *c).max().expect("non-empty");
            let best: Vec<&(&str, Confidence)> =
                hits.iter().filter(|(_, c)| *c == confidence).collect();

            let version = match asset.version.as_deref().filter(|v| !v.trim().is_empty()) {
                None => VersionStatus::Unknown,
                Some(v) => {
                    let verdicts: Vec<Verdict> = best
                        .iter()
                        .map(|(n, _)| version_verdict(n, &asset.product, v))
                        .collect();
                    if verdicts.contains(&Verdict::Affected) {
                        VersionStatus::Affected
                    } else if verdicts.iter().all(|x| *x == Verdict::NotAffected) {
                        continue; // every matching entry excludes this version
                    } else {
                        VersionStatus::Unknown
                    }
                }
            };
            let m = Match {
                asset: asset.name.clone(),
                finding: f.key.clone(),
                confidence,
                version,
                product: best[0].0.to_string(),
                level: priority::level(f, asset.criticality.unwrap_or_default()),
                reason: priority::reason(f, asset.criticality, confidence, version),
            };
            mine.push((m, f));
        }
        mine.sort_by(|(m, f), (n, g)| priority::compare((m.level, f), (n.level, g)));
        out.extend(mine.into_iter().map(|(m, _)| m));
    }
    out
}

/// Matches grouped by finding key, for annotating findings. The asset where
/// the finding is most urgent comes first.
pub fn by_finding(matches: &[Match]) -> BTreeMap<String, Vec<&Match>> {
    let mut map: BTreeMap<String, Vec<&Match>> = BTreeMap::new();
    for m in matches {
        map.entry(m.finding.clone()).or_default().push(m);
    }
    for ms in map.values_mut() {
        ms.sort_by_key(|m| std::cmp::Reverse(m.level));
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;
    use chrono::Utc;

    fn asset(vendor: &str, product: &str, ids: &[&str], version: Option<&str>) -> Asset {
        Asset {
            name: format!("{product} asset"),
            vendor: vendor.into(),
            product: product.into(),
            ids: ids.iter().map(|s| s.to_string()).collect(),
            version: version.map(Into::into),
            location: None,
            criticality: None,
        }
    }

    fn finding(key: &str, vendor: &str, affected: &[&str]) -> Finding {
        Finding {
            key: key.into(),
            vendors: vec![vendor.into()],
            product: affected.first().unwrap_or(&"").to_string(),
            vendor_products: Default::default(),
            affected_products: affected.iter().map(|s| s.to_string()).collect(),
            title: "t".into(),
            description: "d".into(),
            severity: Some(Severity::High),
            cvss_score: None,
            score_source: None,
            epss: None,
            epss_percentile: None,
            known_exploited: false,
            mitigation: None,
            published: None,
            url: None,
            sources: vec![],
            advisory_ids: vec![],
            first_seen: Utc::now(),
        }
    }

    fn run(a: Asset, f: Finding) -> Option<Match> {
        let inv = Inventory {
            organisation: Default::default(),
            assets: vec![a],
        };
        match_findings(&inv, &[f]).into_iter().next()
    }

    const MFP_1518: &str = "SIMATIC S7-1500 CPU 1518-4 PN/DP MFP (6ES7518-4AX00-1AB0) >= V3.1.7";

    #[test]
    fn exact_order_number_and_version_range() {
        let f = finding("CVE-2026-1001", "Siemens", &[MFP_1518]);
        let m = run(
            asset(
                "Siemens",
                "S7-1500 1518 MFP",
                &["6ES7518-4AX00-1AB0"],
                Some("3.1.7"),
            ),
            f.clone(),
        )
        .unwrap();
        assert_eq!(
            (m.confidence, m.version),
            (Confidence::Exact, VersionStatus::Affected)
        );
        // Older firmware is outside ">= V3.1.7": dropped.
        assert!(
            run(
                asset(
                    "Siemens",
                    "S7-1500 1518 MFP",
                    &["6ES7518-4AX00-1AB0"],
                    Some("3.1.5")
                ),
                f
            )
            .is_none()
        );
    }

    #[test]
    fn different_order_number_is_a_different_variant() {
        let f = finding("CVE-2026-1001", "Siemens", &[MFP_1518]);
        assert!(
            run(
                asset(
                    "Siemens",
                    "SIMATIC S7-1500 CPU 1518-4 PN/DP MFP",
                    &["6ES7518-4AX00-1AC0"],
                    None
                ),
                f
            )
            .is_none()
        );
    }

    #[test]
    fn likely_match_without_ids() {
        let f = finding(
            "CVE-2026-1001",
            "Siemens",
            &["SCALANCE XR552-12M (6GK5552-0AA00-2AR2)"],
        );
        let m = run(asset("Siemens", "SCALANCE XR552-12M", &[], None), f).unwrap();
        assert_eq!(
            (m.confidence, m.version),
            (Confidence::Likely, VersionStatus::Unknown)
        );
    }

    #[test]
    fn generic_kev_name_matches_specific_asset() {
        let f = finding("CVE-2026-1002", "Microsoft", &["Windows"]);
        assert!(run(asset("Microsoft", "Windows Server 2022", &[], None), f).is_some());
        let f = finding("CVE-2026-1003", "Microsoft", &["Exchange Server"]);
        assert!(run(asset("Microsoft", "Windows Server 2022", &[], None), f).is_none());
    }

    #[test]
    fn vendor_must_match() {
        let f = finding("CVE-2026-1004", "Fortinet", &["FortiOS"]);
        assert!(run(asset("Siemens", "FortiOS", &[], None), f).is_none());
    }

    #[test]
    fn siemens_branch_ranges() {
        let f = finding(
            "CVE-2026-1005",
            "Siemens",
            &[
                "SIMATIC WinCC OA V3.21 < V3.21.7",
                "SIMATIC WinCC OA V3.20 < V3.20.17.1",
                "SIMATIC WinCC OA V3.19 < V3.19.27",
            ],
        );
        let a = |v| asset("Siemens", "SIMATIC WinCC OA", &[], Some(v));
        assert_eq!(
            run(a("3.20.10"), f.clone()).unwrap().version,
            VersionStatus::Affected
        );
        assert!(
            run(a("3.20.17.1"), f.clone()).is_none(),
            "fixed in its branch"
        );
        assert!(
            run(a("3.22.1"), f).is_none(),
            "no listed branch covers 3.22"
        );
    }

    #[test]
    fn update_suffix() {
        assert_eq!(
            version_verdict(
                "WinCC Panel Image Setup < V17 Update 9",
                "WinCC Panel Image Setup",
                "17 Update 4"
            ),
            Verdict::Affected
        );
        assert_eq!(
            version_verdict(
                "WinCC Panel Image Setup < V17 Update 9",
                "WinCC Panel Image Setup",
                "17 Update 9"
            ),
            Verdict::NotAffected
        );
    }

    #[test]
    fn cisco_explicit_versions() {
        let f = finding(
            "CVE-2026-1006",
            "Cisco",
            &[
                "Cisco IOS XE Software 16.6.2",
                "Cisco IOS XE Software 16.7.1",
                "Cisco IOS XE Software 16.7.1a",
            ],
        );
        let a = |v| asset("Cisco", "Cisco IOS XE Software", &[], Some(v));
        assert_eq!(
            run(a("16.7.1"), f.clone()).unwrap().version,
            VersionStatus::Affected
        );
        assert!(run(a("17.9.4"), f.clone()).is_none(), "version not listed");
        let nx = finding(
            "CVE-2026-1007",
            "Cisco",
            &["Cisco NX-OS Software 10.6(3) when installed on Cisco Nexus 9000 Series Switches"],
        );
        let a = asset("Cisco", "Cisco NX-OS Software", &[], Some("10.6(3)"));
        assert_eq!(run(a, nx).unwrap().version, VersionStatus::Affected);
    }

    #[test]
    fn branch_lists() {
        let n = "RUGGEDCOM APE1808 with Palo Alto Networks PAN-OS (10.2 All, 11.1 All, 11.2 All)";
        assert_eq!(
            version_verdict(n, "RUGGEDCOM APE1808", "11.1.4"),
            Verdict::Affected
        );
        assert_eq!(
            version_verdict(n, "RUGGEDCOM APE1808", "12.1.0"),
            Verdict::NotAffected
        );
    }

    #[test]
    fn cisa_notations() {
        let v = |n: &str, ver: &str| version_verdict(n, "", ver);
        assert_eq!(
            v("Mitsubishi Electric GX Works3: vers:all/*", "1.0"),
            Verdict::Affected
        );
        assert_eq!(v("Foo vers:intdot/<4.2", "4.1.9"), Verdict::Affected);
        assert_eq!(v("Foo vers:intdot/<4.2", "4.2"), Verdict::NotAffected);
        assert_eq!(v("Foo vers:intdot/>=7.80|<11.0", "9.1"), Verdict::Affected);
        assert_eq!(
            v("Foo vers:intdot/>=7.80|<11.0", "7.5"),
            Verdict::NotAffected
        );
        assert_eq!(
            v("Foo vers:intdot/>=7.80|<11.0", "11.0"),
            Verdict::NotAffected
        );
        assert_eq!(
            v(
                "PowerLogic Engineering Suite (PLES) Versions prior to 2.36.3",
                "2.36.2"
            ),
            Verdict::Affected
        );
        assert_eq!(
            v(
                "PowerLogic Engineering Suite (PLES) Versions prior to 2.36.3",
                "2.36.3"
            ),
            Verdict::NotAffected
        );
        assert_eq!(v("Modicon M262 All Versions", "5.1"), Verdict::Affected);
        assert_eq!(
            v(
                "RTU500 series CMU Firmware versions 13.8.1 – 13.8.2",
                "13.8.2"
            ),
            Verdict::Affected
        );
        assert_eq!(
            v(
                "RTU500 series CMU Firmware versions 13.8.1 – 13.8.2",
                "13.8.3"
            ),
            Verdict::NotAffected
        );
        assert_eq!(
            v("Mitsubishi Electric MobileHMI: <=10.97.3", "10.97.3"),
            Verdict::Affected
        );
        assert_eq!(
            v("ICONICS Suite: >=10.97|<=10.97.2", "10.97.1"),
            Verdict::Affected
        );
        assert_eq!(
            v("ICONICS Suite: >=10.97|<=10.97.2", "10.96"),
            Verdict::NotAffected
        );
        assert_eq!(
            v("RTU500 series CMU Firmware version 13.9.2", "13.9.2"),
            Verdict::Affected
        );
        assert_eq!(
            v("RTU500 series CMU Firmware version 13.9.2", "13.9.3"),
            Verdict::NotAffected
        );
    }

    #[test]
    fn moxa_phrases() {
        let v = |n: &str, ver: &str| version_verdict(n, "", ver);
        let n = "NPort 6100/6200 Series Firmware v2.3 and earlier";
        assert_eq!(v(n, "2.3"), Verdict::Affected);
        assert_eq!(v(n, "2.2.1"), Verdict::Affected);
        assert_eq!(v(n, "2.4"), Verdict::NotAffected);
        assert_eq!(
            v("UC-2100 MIL1 V1.15 and before", "1.16"),
            Verdict::NotAffected
        );
        assert_eq!(v("Foo firmware 4.0 or later", "4.1"), Verdict::Affected);
        assert_eq!(v("Foo firmware 4.0 or later", "3.9"), Verdict::NotAffected);
    }

    #[test]
    fn interval_logic() {
        let b = parse_bounds("<1.0|>=2.0|<3.0|=5.0");
        assert!(in_bounds("0.9", &b));
        assert!(!in_bounds("1.5", &b));
        assert!(in_bounds("2.5", &b));
        assert!(!in_bounds("4.0", &b));
        assert!(in_bounds("5.0", &b));
    }

    #[test]
    fn unknown_version_kept_for_unversioned_names() {
        let f = finding(
            "CVE-2026-1008",
            "Cisco",
            &["Cisco Secure Firewall Adaptive Security Appliance (ASA) Software"],
        );
        let m = run(
            asset(
                "Cisco",
                "Secure Firewall Adaptive Security Appliance (ASA) Software",
                &[],
                Some("9.20.2"),
            ),
            f,
        )
        .unwrap();
        assert_eq!(m.version, VersionStatus::Unknown);
    }

    #[test]
    fn version_ordering() {
        assert_eq!(cmp_versions("3.1.7", "3.1.10"), Ordering::Less);
        assert_eq!(cmp_versions("V4.2", "4.2.0"), Ordering::Equal);
        assert_eq!(cmp_versions("16.7.1a", "16.7.1"), Ordering::Greater);
        assert_eq!(cmp_versions("17 Update 4", "17 Update 9"), Ordering::Less);
        assert_eq!(cmp_versions("17", "17 Update 9"), Ordering::Less);
        assert_eq!(cmp_versions("9.3(7)", "9.3(10)"), Ordering::Less);
    }

    #[test]
    fn inventory_validation() {
        let ok = r#"
            [organisation]
            name = "Demo"
            [[asset]]
            name = "PLC 1"
            vendor = "Siemens"
            product = "SIMATIC S7-1500"
            ids = ["6ES7518-4AX00-1AB0"]
            version = "3.1.7"
        "#;
        assert_eq!(Inventory::parse(ok).unwrap().assets.len(), 1);
        assert!(
            Inventory::parse(&format!(
                "{ok}\n[[asset]]\nname = \"PLC 1\"\nvendor = \"X\"\nproduct = \"Y\""
            ))
            .is_err()
        );
        assert!(
            Inventory::parse("[[asset]]\nname = \"a\"\nvendor = \"\"\nproduct = \"p\"").is_err()
        );
        assert!(
            Inventory::parse("[[asset]]\nname = \"a\"\nvendor = \"v\"\nproduct = \"p\"\ntypo = 1")
                .is_err()
        );
    }

    #[test]
    fn criticality_is_high_medium_or_low() {
        let parse = |line: &str| {
            Inventory::parse(&format!(
                "[[asset]]\nname = \"a\"\nvendor = \"v\"\nproduct = \"p\"\n{line}"
            ))
        };
        for (line, expected) in [
            ("criticality = \"high\"", Some(Criticality::High)),
            ("criticality = \"medium\"", Some(Criticality::Medium)),
            ("criticality = \"low\"", Some(Criticality::Low)),
            ("", None),
        ] {
            assert_eq!(parse(line).unwrap().assets[0].criticality, expected);
        }
        for bad in ["High", "critical", "", " low"] {
            let err = format!(
                "{:#}",
                parse(&format!("criticality = \"{bad}\"")).unwrap_err()
            );
            for allowed in ["`high`", "`medium`", "`low`"] {
                assert!(err.contains(allowed), "{bad:?}: {err}");
            }
        }
    }

    #[test]
    fn matches_are_prioritised_per_asset() {
        let product = "SIMATIC WinCC OA";
        let named = |name: &str, criticality| Asset {
            name: name.into(),
            criticality,
            ..asset("Siemens", product, &[], None)
        };
        let inv = Inventory {
            organisation: Default::default(),
            assets: vec![
                named("lab", Some(Criticality::Low)),
                named("plant", Some(Criticality::High)),
                named("unset", None),
            ],
        };
        let high = finding("CVE-2026-1", "Siemens", &[product]);
        let exploited = Finding {
            known_exploited: true,
            ..finding("CVE-2026-2", "Siemens", &[product])
        };
        let ms = match_findings(&inv, &[high, exploited]);
        let got: Vec<_> = ms
            .iter()
            .map(|m| (m.asset.as_str(), m.finding.as_str(), m.level))
            .collect();
        assert_eq!(
            got,
            [
                ("lab", "CVE-2026-2", Level::Soon),
                ("lab", "CVE-2026-1", Level::Monitor),
                ("plant", "CVE-2026-2", Level::ActNow),
                ("plant", "CVE-2026-1", Level::Scheduled),
                ("unset", "CVE-2026-2", Level::Soon),
                ("unset", "CVE-2026-1", Level::Scheduled),
            ]
        );
        assert_eq!(
            ms[4].reason,
            "exploited, on a medium-criticality asset (criticality not set), confirm version"
        );
        assert_eq!(by_finding(&ms)["CVE-2026-2"][0].asset, "plant");
    }
}
