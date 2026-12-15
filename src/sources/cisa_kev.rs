//! CISA Known Exploited Vulnerabilities (KEV) catalog.
//!
//! KEV lists vulnerabilities that CISA has confirmed are being exploited in
//! the wild. It carries no CVSS score, so every entry is marked
//! `known_exploited = true` and left with `severity = None`; scores are added
//! later by enrichment from NVD.
//!
//! The catalog is published at
//! <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> and mirrored
//! by CISA itself in the `cisagov/kev-data` GitHub repository, which is the
//! default here.

use super::Source;
use crate::model::Advisory;
use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::NaiveDate;
use serde::Deserialize;

pub const DEFAULT_URL: &str = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";

pub struct CisaKev {
    url: String,
}

impl Default for CisaKev {
    fn default() -> Self {
        let url = std::env::var("UNIVM_KEV_URL").unwrap_or_else(|_| DEFAULT_URL.to_string());
        Self { url }
    }
}

#[async_trait]
impl Source for CisaKev {
    fn name(&self) -> &'static str {
        "cisa-kev"
    }

    async fn fetch(&self, client: &reqwest::Client) -> Result<Vec<Advisory>> {
        let body = client
            .get(&self.url)
            .send()
            .await
            .with_context(|| format!("requesting {}", self.url))?
            .error_for_status()?
            .text()
            .await?;
        parse(&body)
    }
}

// Raw shape of the KEV JSON. Only the fields UniVM uses are declared; serde
// ignores the rest, so new fields CISA adds do not break parsing. Fields we
// rely on are required, so a renamed or removed field fails loudly instead of
// producing empty records.
#[derive(Deserialize)]
struct Catalog {
    count: usize,
    vulnerabilities: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    #[serde(rename = "cveID")]
    cve_id: String,
    vendor_project: String,
    product: String,
    vulnerability_name: String,
    date_added: String,
    short_description: String,
    required_action: String,
}

/// Parse the KEV catalog JSON into advisories.
pub fn parse(json: &str) -> Result<Vec<Advisory>> {
    let catalog: Catalog =
        serde_json::from_str(json).context("KEV JSON did not match the expected format")?;

    if catalog.count != catalog.vulnerabilities.len() {
        tracing::warn!(
            declared = catalog.count,
            actual = catalog.vulnerabilities.len(),
            "KEV entry count does not match the catalog header"
        );
    }

    catalog
        .vulnerabilities
        .into_iter()
        .map(|e| {
            let published = NaiveDate::parse_from_str(&e.date_added, "%Y-%m-%d")
                .with_context(|| format!("{}: bad dateAdded {:?}", e.cve_id, e.date_added))?;
            Ok(Advisory {
                url: Some(format!("https://nvd.nist.gov/vuln/detail/{}", e.cve_id)),
                id: e.cve_id.clone(),
                source: "cisa-kev".into(),
                cves: vec![e.cve_id],
                vendor: e.vendor_project,
                affected_products: vec![e.product.clone()],
                product: e.product,
                title: e.vulnerability_name,
                description: e.short_description,
                severity: None,
                cvss_score: None,
                known_exploited: true,
                mitigation: Some(e.required_action),
                published: Some(published),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = include_str!("../../tests/fixtures/kev_sample.json");

    #[test]
    fn parses_sample_catalog() {
        let advisories = parse(SAMPLE).expect("sample should parse");
        assert_eq!(advisories.len(), 5);

        let cisco: Vec<_> = advisories.iter().filter(|a| a.vendor == "Cisco").collect();
        assert_eq!(cisco.len(), 3);

        for a in &advisories {
            assert!(a.id.starts_with("CVE-"), "id should be a CVE: {}", a.id);
            assert_eq!(a.cves, vec![a.id.clone()]);
            assert!(a.known_exploited);
            assert!(a.is_actionable(), "KEV entries are always actionable");
            assert!(a.published.is_some());
            assert!(a.mitigation.as_deref().is_some_and(|m| !m.is_empty()));
        }
    }

    #[test]
    fn rejects_missing_required_field() {
        // A KEV entry without cveID must be an error, not a silently empty record.
        let broken = r#"{"count":1,"vulnerabilities":[{"vendorProject":"X","product":"Y",
            "vulnerabilityName":"Z","dateAdded":"2026-01-01","shortDescription":"d","requiredAction":"r"}]}"#;
        assert!(parse(broken).is_err());
    }

    #[test]
    fn rejects_bad_date() {
        let broken = r#"{"count":1,"vulnerabilities":[{"cveID":"CVE-2026-1","vendorProject":"X","product":"Y",
            "vulnerabilityName":"Z","dateAdded":"01/02/2026","shortDescription":"d","requiredAction":"r"}]}"#;
        assert!(parse(broken).is_err());
    }

    #[test]
    fn ignores_unknown_fields() {
        let extra = r#"{"count":1,"catalogVersion":"x","vulnerabilities":[{"cveID":"CVE-2026-1","vendorProject":"X",
            "product":"Y","vulnerabilityName":"Z","dateAdded":"2026-01-01","shortDescription":"d",
            "requiredAction":"r","someNewField":true}]}"#;
        assert_eq!(parse(extra).unwrap().len(), 1);
    }
}
