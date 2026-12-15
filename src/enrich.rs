//! Enrichment: extra facts about a CVE that the sources don't provide.
//!
//! - **CVSS score from the official CVE record.** CISA's KEV list has no
//!   scores. Every CVE has an official record published by the CVE Program,
//!   containing the score from the CNA (the organisation that assigned the
//!   CVE, usually the vendor) and, for many CVEs, a score added by CISA
//!   ("CISA-ADP"). Records are read from the CVE Program's `cvelistV5`
//!   repository, which has no strict rate limit, unlike the NVD API
//!   (5 requests per 30 seconds without a key).
//! - **EPSS** (Exploit Prediction Scoring System, by FIRST): the estimated
//!   probability that a CVE is exploited in the next 30 days, from a model
//!   trained on real exploitation data. Used to rank which of many
//!   High/Critical findings to patch first.
//!
//! Lookups are cached in the database so each run only fetches what is
//! missing or stale.

use anyhow::{Context, Result};
use futures::{StreamExt, stream};
use serde::Deserialize;

const CVE_RECORD_BASE: &str = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves";
const EPSS_API: &str = "https://api.first.org/data/v1/epss";
/// The EPSS API accepts up to 2000 characters of CVE IDs per request.
const EPSS_BATCH: usize = 80;
const CONCURRENCY: usize = 8;

/// A CVSS score and where it came from.
#[derive(Debug, Clone, PartialEq)]
pub struct Score {
    pub cvss: f32,
    /// "CNA" or the ADP's short name, e.g. "CISA-ADP".
    pub provider: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Epss {
    pub cve: String,
    /// Probability of exploitation in the next 30 days, 0.0–1.0.
    pub probability: f32,
    /// Share of all CVEs with a lower score, 0.0–1.0.
    pub percentile: f32,
}

/// Is this a well-formed CVE ID? Guards URL building against odd input.
pub fn is_cve_id(s: &str) -> bool {
    let mut parts = s.split('-');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some("CVE"), Some(y), Some(n), None)
            if y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit())
            && n.len() >= 4 && n.bytes().all(|b| b.is_ascii_digit())
    )
}

/// URL of a CVE record in cvelistV5: `cves/<year>/<number / 1000>xxx/<id>.json`.
pub fn cve_record_url(cve: &str) -> Option<String> {
    if !is_cve_id(cve) {
        return None;
    }
    let mut parts = cve.split('-').skip(1);
    let year = parts.next()?;
    let num: u64 = parts.next()?.parse().ok()?;
    Some(format!(
        "{CVE_RECORD_BASE}/{year}/{}xxx/{cve}.json",
        num / 1000
    ))
}

// --- CVE record (CVE JSON 5) ------------------------------------------------

#[derive(Deserialize)]
struct CveRecord {
    containers: Containers,
}

#[derive(Deserialize)]
struct Containers {
    cna: Container,
    #[serde(default)]
    adp: Vec<Container>,
}

#[derive(Deserialize)]
struct Container {
    #[serde(rename = "providerMetadata")]
    provider: Option<Provider>,
    #[serde(default)]
    metrics: Vec<RecordMetric>,
}

#[derive(Deserialize)]
struct Provider {
    #[serde(rename = "shortName")]
    short_name: Option<String>,
}

#[derive(Deserialize)]
struct RecordMetric {
    #[serde(rename = "cvssV4_0")]
    v4_0: Option<BaseScore>,
    #[serde(rename = "cvssV3_1")]
    v3_1: Option<BaseScore>,
    #[serde(rename = "cvssV3_0")]
    v3_0: Option<BaseScore>,
}

#[derive(Deserialize)]
struct BaseScore {
    #[serde(rename = "baseScore")]
    base_score: f32,
}

/// Highest CVSS v4/v3 score in one container.
fn best(c: &Container) -> Option<f32> {
    c.metrics
        .iter()
        .flat_map(|m| [m.v4_0.as_ref(), m.v3_1.as_ref(), m.v3_0.as_ref()])
        .flatten()
        .map(|s| s.base_score)
        .filter(|s| (0.0..=10.0).contains(s))
        .reduce(f32::max)
}

/// Pick a score from a CVE record: the CNA's if it gave one, else the
/// highest from an ADP such as CISA.
pub fn parse_cve_record(json: &str) -> Result<Option<Score>> {
    let rec: CveRecord = serde_json::from_str(json).context("not a CVE JSON 5 record")?;
    if let Some(cvss) = best(&rec.containers.cna) {
        return Ok(Some(Score {
            cvss,
            provider: "CNA".into(),
        }));
    }
    Ok(rec
        .containers
        .adp
        .iter()
        .filter_map(|a| {
            best(a).map(|cvss| Score {
                cvss,
                provider: a
                    .provider
                    .as_ref()
                    .and_then(|p| p.short_name.clone())
                    .unwrap_or_else(|| "ADP".into()),
            })
        })
        .reduce(|a, b| if b.cvss > a.cvss { b } else { a }))
}

/// Look up scores for many CVEs. Returns (cve, score) for every CVE that
/// was checked, with `None` where the record has no usable score; CVEs whose
/// lookup failed (network error, record not published yet) are left out so
/// they are retried next run.
pub async fn fetch_scores(
    client: &reqwest::Client,
    cves: &[String],
) -> Vec<(String, Option<Score>)> {
    stream::iter(cves.iter().cloned())
        .map(|cve| async move {
            let url = cve_record_url(&cve)?;
            let text = match crate::http::get_text_opt(client, &url).await {
                Ok(Some(t)) => t,
                Ok(None) => {
                    tracing::debug!(%cve, "no CVE record yet");
                    return None;
                }
                Err(e) => {
                    tracing::warn!(%cve, error = %format!("{e:#}"), "CVE record lookup failed");
                    return None;
                }
            };
            match parse_cve_record(&text) {
                Ok(score) => Some((cve, score)),
                Err(e) => {
                    tracing::warn!(%cve, error = %e, "unreadable CVE record");
                    None
                }
            }
        })
        .buffer_unordered(CONCURRENCY)
        .filter_map(|x| async { x })
        .collect()
        .await
}

// --- EPSS --------------------------------------------------------------------

#[derive(Deserialize)]
struct EpssResponse {
    #[serde(default)]
    data: Vec<EpssRow>,
}

#[derive(Deserialize)]
struct EpssRow {
    cve: String,
    epss: String,
    percentile: String,
}

pub fn parse_epss(json: &str) -> Result<Vec<Epss>> {
    let resp: EpssResponse =
        serde_json::from_str(json).context("EPSS response not in the expected format")?;
    Ok(resp
        .data
        .into_iter()
        .filter_map(|r| {
            let probability: f32 = r.epss.trim().parse().ok()?;
            let percentile: f32 = r.percentile.trim().parse().ok()?;
            ((0.0..=1.0).contains(&probability) && (0.0..=1.0).contains(&percentile)).then_some(
                Epss {
                    cve: r.cve,
                    probability,
                    percentile,
                },
            )
        })
        .collect())
}

/// Stop after this many failed EPSS batches in a row: the service is
/// probably down, and hammering it won't help. Missing scores are retried
/// on the next run.
const MAX_CONSECUTIVE_FAILURES: usize = 3;

/// Fetch EPSS scores in batches. Failed batches are logged and skipped.
pub async fn fetch_epss(client: &reqwest::Client, cves: &[String]) -> Vec<Epss> {
    let valid: Vec<&str> = cves
        .iter()
        .map(String::as_str)
        .filter(|c| is_cve_id(c))
        .collect();
    let mut out = Vec::new();
    let mut failures = 0;
    for batch in valid.chunks(EPSS_BATCH) {
        let url = format!("{EPSS_API}?cve={}&limit={}", batch.join(","), batch.len());
        let result = async {
            let text = crate::http::get_text(client, &url).await?;
            parse_epss(&text)
        }
        .await;
        match result {
            Ok(mut rows) => {
                failures = 0;
                out.append(&mut rows);
            }
            Err(e) => {
                failures += 1;
                tracing::warn!(error = %format!("{e:#}"), "EPSS batch failed");
                if failures >= MAX_CONSECUTIVE_FAILURES {
                    tracing::warn!("EPSS unreachable, giving up for this run");
                    break;
                }
            }
        }
    }
    out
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
    fn record_urls() {
        assert_eq!(
            cve_record_url("CVE-2021-44228").unwrap(),
            format!("{CVE_RECORD_BASE}/2021/44xxx/CVE-2021-44228.json")
        );
        assert_eq!(
            cve_record_url("CVE-2026-0342").unwrap(),
            format!("{CVE_RECORD_BASE}/2026/0xxx/CVE-2026-0342.json")
        );
        assert_eq!(
            cve_record_url("CVE-2026-140097").unwrap(),
            format!("{CVE_RECORD_BASE}/2026/140xxx/CVE-2026-140097.json")
        );
        assert!(cve_record_url("CVE-2026-1/../../x").is_none());
        assert!(cve_record_url("cisco-sa-x/1").is_none());
    }

    #[test]
    fn cna_score_preferred() {
        let s = parse_cve_record(&fixture("cve_record_cna_v4.json"))
            .unwrap()
            .unwrap();
        assert_eq!(
            s,
            Score {
                cvss: 9.1,
                provider: "CNA".into()
            }
        );
    }

    #[test]
    fn adp_score_when_cna_has_none() {
        // Log4Shell: the CNA gave no CVSS score; CISA's ADP container did.
        let s = parse_cve_record(&fixture("cve_record_adp_only.json"))
            .unwrap()
            .unwrap();
        assert_eq!(
            s,
            Score {
                cvss: 10.0,
                provider: "CISA-ADP".into()
            }
        );
    }

    #[test]
    fn record_without_scores() {
        let json = r#"{"containers":{"cna":{"metrics":[{"other":{"type":"x"}}]}}}"#;
        assert_eq!(parse_cve_record(json).unwrap(), None);
    }

    #[test]
    fn epss_strings_are_parsed() {
        let rows = parse_epss(&fixture("epss_response.json")).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].cve, "CVE-2021-40438");
        assert!((rows[0].probability - 0.97224).abs() < 1e-6);
        assert!((rows[1].percentile - 0.99999).abs() < 1e-6);
    }

    #[test]
    fn epss_rejects_out_of_range() {
        let json = r#"{"data":[{"cve":"CVE-2026-1","epss":"1.5","percentile":"0.5"},
                                {"cve":"CVE-2026-2","epss":"abc","percentile":"0.5"}]}"#;
        assert!(parse_epss(json).unwrap().is_empty());
    }
}
