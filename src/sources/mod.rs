//! Collectors: one per advisory source.
//!
//! Each collector fetches raw data from one vendor or feed and converts it
//! into [`Advisory`] records. Parsing is kept separate from fetching so it can
//! be tested against saved sample files without network access.

pub mod cisa_kev;
pub mod csaf_provider;
pub mod moxa;

use crate::model::Advisory;
use anyhow::Result;
use async_trait::async_trait;

#[async_trait]
pub trait Source: Send + Sync {
    /// Short, stable identifier used in records and on the command line.
    fn name(&self) -> &'static str;

    /// Fetch the source and return its advisories in normalised form.
    async fn fetch(&self, client: &reqwest::Client) -> Result<Vec<Advisory>>;
}

/// All available sources. `lookback_days` limits vendor feeds to advisories
/// published or updated within that many days.
pub fn all(lookback_days: i64) -> Vec<Box<dyn Source>> {
    vec![
        Box::new(cisa_kev::CisaKev::default()),
        Box::new(csaf_provider::CsafProvider::siemens(lookback_days)),
        Box::new(csaf_provider::CsafProvider::cisco(lookback_days)),
        Box::new(csaf_provider::CsafProvider::cisa_ics(lookback_days)),
        Box::new(csaf_provider::CsafProvider::schneider(lookback_days)),
        Box::new(csaf_provider::CsafProvider::fortinet(lookback_days)),
        Box::new(moxa::Moxa::new(lookback_days)),
    ]
}
