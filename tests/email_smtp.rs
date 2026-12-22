//! Sends a real digest to a local test SMTP server (Mailpit) and checks that
//! it arrived. Skipped unless `UNIVM_TEST_MAILPIT` is set to the Mailpit
//! host; CI starts Mailpit as a service container for this.

use chrono::{NaiveDate, Utc};
use univm::email::{self, EmailConfig};
use univm::findings::{ChangeKind, Finding};
use univm::model::Severity;
use univm::report::Digest;

#[tokio::test]
async fn digest_is_delivered_over_smtp() {
    let Ok(host) = std::env::var("UNIVM_TEST_MAILPIT") else {
        eprintln!("UNIVM_TEST_MAILPIT not set; skipping");
        return;
    };

    let f = Finding {
        key: "CVE-2026-12345".into(),
        vendors: vec!["Siemens".into()],
        product: "SIMATIC S7-1500".into(),
        vendor_products: Default::default(),
        affected_products: vec![],
        title: "t".into(),
        description: "d".into(),
        severity: Some(Severity::Critical),
        cvss_score: Some(9.8),
        score_source: Some("siemens".into()),
        epss: Some(0.5),
        epss_percentile: Some(0.99),
        known_exploited: true,
        mitigation: Some("Fix: update to V3.1".into()),
        published: None,
        url: None,
        sources: vec!["siemens".into()],
        advisory_ids: vec![],
        first_seen: Utc::now(),
    };
    let changes = vec![(ChangeKind::NowExploited, &f)];
    let digest = Digest {
        date: NaiveDate::from_ymd_opt(2026, 12, 16).unwrap(),
        changes: &changes,
        total_findings: 1,
        assets: None,
    };

    let vars = [
        ("UNIVM_SMTP_HOST", host.as_str()),
        ("UNIVM_SMTP_PORT", "1025"),
        ("UNIVM_SMTP_SECURITY", "none"),
        ("UNIVM_EMAIL_FROM", "UniVM <univm@example.com>"),
        ("UNIVM_EMAIL_TO", "analyst@example.com"),
    ];
    let cfg = EmailConfig::from_lookup(|k| {
        vars.iter()
            .find(|(n, _)| *n == k)
            .map(|(_, v)| v.to_string())
    })
    .unwrap()
    .unwrap();
    email::send(&cfg, &digest.title(), &digest.plain_text())
        .await
        .expect("send");

    // Ask Mailpit's API what it received.
    let api = format!("http://{host}:8025/api/v1/messages");
    let list: serde_json::Value = reqwest::get(&api).await.unwrap().json().await.unwrap();
    let subjects: Vec<&str> = list["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["Subject"].as_str())
        .collect();
    assert!(
        subjects.contains(&"UniVM: 1 now exploited (2026-12-16)"),
        "received subjects: {subjects:?}"
    );
}
