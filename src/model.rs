//! The common advisory format that every source is normalised into.
//!
//! Each vendor publishes advisories in its own shape (HTML, CSAF JSON, RSS,
//! PDF). Collectors convert those into [`Advisory`], so the rest of UniVM
//! (storage, filtering, alerts) never needs to know where a record came from.

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Qualitative severity, following the CVSS v3/v4 rating bands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Map a CVSS base score (0.0–10.0) to its rating band.
    pub fn from_cvss(score: f32) -> Option<Self> {
        match score {
            s if !(0.0..=10.0).contains(&s) || s.is_nan() => None,
            0.0 => Some(Self::None),
            s if s < 4.0 => Some(Self::Low),
            s if s < 7.0 => Some(Self::Medium),
            s if s < 9.0 => Some(Self::High),
            _ => Some(Self::Critical),
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::None => "None",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        };
        f.write_str(s)
    }
}

/// One security advisory, in UniVM's normalised form.
///
/// Fields mirror what an analyst needs in an alert: what is affected, how bad
/// it is, what to do about it, and where it came from. Anything a source does
/// not provide is left as `None` rather than guessed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Advisory {
    /// Identifier unique within the source (e.g. a CVE ID or a vendor advisory ID).
    pub id: String,
    /// Which collector produced this record (e.g. "cisa-kev").
    pub source: String,
    /// CVE IDs covered by this advisory. May be empty for vendor-only advisories.
    pub cves: Vec<String>,
    /// Vendor / OEM name.
    pub vendor: String,
    /// Short summary of the affected product line(s), e.g. "IOS, IOS XE".
    pub product: String,
    /// Every affected product/version as named by the source. Used later to
    /// match advisories against an asset inventory.
    pub affected_products: Vec<String>,
    pub title: String,
    pub description: String,
    pub severity: Option<Severity>,
    pub cvss_score: Option<f32>,
    /// True if the vulnerability is known to be exploited in the wild.
    pub known_exploited: bool,
    /// Recommended fix or workaround.
    pub mitigation: Option<String>,
    pub published: Option<NaiveDate>,
    /// Link to the original advisory.
    pub url: Option<String>,
}

impl Advisory {
    /// Whether this advisory should be reported.
    ///
    /// Critical and High severity are always reported. Anything known to be
    /// exploited in the wild is reported too, even without a score: active
    /// exploitation is a stronger signal than a CVSS number.
    pub fn is_actionable(&self) -> bool {
        self.known_exploited || matches!(self.severity, Some(s) if s >= Severity::High)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cvss_bands() {
        assert_eq!(Severity::from_cvss(0.0), Some(Severity::None));
        assert_eq!(Severity::from_cvss(3.9), Some(Severity::Low));
        assert_eq!(Severity::from_cvss(4.0), Some(Severity::Medium));
        assert_eq!(Severity::from_cvss(7.0), Some(Severity::High));
        assert_eq!(Severity::from_cvss(8.9), Some(Severity::High));
        assert_eq!(Severity::from_cvss(9.0), Some(Severity::Critical));
        assert_eq!(Severity::from_cvss(10.0), Some(Severity::Critical));
        assert_eq!(Severity::from_cvss(10.1), None);
        assert_eq!(Severity::from_cvss(-1.0), None);
        assert_eq!(Severity::from_cvss(f32::NAN), None);
    }

    #[test]
    fn severity_ordering() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
    }
}
