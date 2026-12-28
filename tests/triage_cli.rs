//! Runs the real `univm` program against a temporary database to check triage
//! from the command line to the exported files. No internet: the one source
//! used is served by this test.

use chrono::{DateTime, Duration, Utc};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::Command;
use univm::model::{Advisory, Severity};
use univm::store::Store;
use univm::triage::{Decision, Status};

const REASON: &str = "zebra-secret-reason";

/// A temporary folder with a database, removed at the end of the test.
struct Sandbox(PathBuf);

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Output {
    ok: bool,
    stdout: String,
    stderr: String,
}

impl Sandbox {
    /// Four High findings from Cisco, CVE-2026-1001 to CVE-2026-1004.
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("univm-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sandbox = Self(dir);
        let advisories: Vec<Advisory> = (1001..=1004)
            .map(|n| Advisory {
                id: format!("cisco-sa-{n}/CVE-2026-{n}"),
                source: "cisco".into(),
                cves: vec![format!("CVE-2026-{n}")],
                vendor: "Cisco".into(),
                product: "Cisco IOS XE Software".into(),
                affected_products: vec!["Cisco IOS XE Software 16.6.2".into()],
                title: format!("Issue {n}"),
                description: "d".into(),
                severity: Some(Severity::High),
                cvss_score: Some(8.1),
                known_exploited: false,
                mitigation: Some("Upgrade".into()),
                published: Some(Utc::now().date_naive() - Duration::days(3)),
                url: Some("https://example.com/advisory".into()),
            })
            .collect();
        sandbox
            .store()
            .upsert(&advisories, Utc::now() - Duration::days(2))
            .unwrap();
        sandbox
    }

    fn store(&self) -> Store {
        Store::open(self.0.join("univm.db")).unwrap()
    }

    fn run_with(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let out = Command::new(env!("CARGO_BIN_EXE_univm"))
            .args(args)
            .envs(env.iter().copied())
            .env("NO_PROXY", "127.0.0.1")
            .current_dir(&self.0)
            .output()
            .unwrap();
        Output {
            ok: out.status.success(),
            stdout: String::from_utf8(out.stdout).unwrap(),
            stderr: String::from_utf8(out.stderr).unwrap(),
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        let out = self.run_with(args, &[]);
        assert!(out.ok, "{args:?} failed: {}", out.stderr);
        out
    }

    /// Exported files by name, without their timestamps.
    fn export(&self, dir: &str) -> BTreeMap<String, String> {
        let inventory = concat!(env!("CARGO_MANIFEST_DIR"), "/inventory.example.toml");
        self.run(&["export", "--out", dir, "--inventory", inventory]);
        std::fs::read_dir(self.0.join(dir))
            .unwrap()
            .map(|e| {
                let path = e.unwrap().path();
                let mut text = std::fs::read_to_string(&path).unwrap();
                if path.extension().unwrap() == "json" {
                    let mut v: serde_json::Value = serde_json::from_str(&text).unwrap();
                    assert!(v.as_object_mut().unwrap().remove("generated_at").is_some());
                    text = v.to_string();
                } else {
                    text = text
                        .lines()
                        .filter(|l| !l.contains("<lastBuildDate>"))
                        .collect::<Vec<_>>()
                        .join("\n");
                }
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                (name, text)
            })
            .collect()
    }
}

fn next_month() -> String {
    (Utc::now().date_naive() + Duration::days(30)).to_string()
}

/// An acceptance made 30 days ago that ended yesterday.
fn expired_acceptance() -> Decision {
    let then: DateTime<Utc> = Utc::now() - Duration::days(30);
    let yesterday = (Utc::now() - Duration::days(1)).date_naive();
    Decision::new(Status::Accepted, Some(REASON), Some(yesterday), false, then).unwrap()
}

/// Serve a KEV catalog listing `cves` to every request; returns its URL.
fn serve_kev(cves: &[&str]) -> String {
    let entries: Vec<_> = cves
        .iter()
        .map(|c| {
            serde_json::json!({
                "cveID": c, "vendorProject": "Cisco", "product": "IOS XE",
                "vulnerabilityName": "n", "dateAdded": "2026-12-01",
                "shortDescription": "d", "requiredAction": "Patch",
            })
        })
        .collect();
    let body = serde_json::json!({"count": entries.len(), "vulnerabilities": entries}).to_string();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/kev.json", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let _ = conn.read(&mut [0u8; 4096]);
            let _ = write!(
                conn,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    url
}

#[test]
fn sets_shows_and_clears_a_status() {
    let s = Sandbox::new("set");
    assert!(
        s.run(&["triage", "CVE-2026-1001"])
            .stdout
            .contains("Status: open")
    );

    s.run(&["triage", "cve-2026-1001", "patched"]);
    let shown = s.run(&["triage", "CVE-2026-1001"]).stdout;
    assert!(shown.contains("Status: patched"), "{shown}");

    let until = next_month();
    s.run(&[
        "triage",
        "CVE-2026-1001",
        "accepted",
        "--reason",
        REASON,
        "--until",
        &until,
    ]);
    let shown = s.run(&["triage", "CVE-2026-1001"]).stdout;
    assert!(
        shown.contains(&format!("accepted until {until}")),
        "{shown}"
    );
    assert!(shown.contains(REASON));

    s.run(&["triage", "CVE-2026-1001", "open"]);
    assert!(s.store().triage().unwrap().is_empty());
}

#[test]
fn rejects_bad_decisions_without_saving_them() {
    let s = Sandbox::new("bad");
    let today = Utc::now().date_naive().to_string();
    let until = next_month();
    for args in [
        &["triage", "CVE-2026-9999", "patched"][..],
        &["triage", "CVE-2026-1001", "fixed"],
        &["triage", "CVE-2026-1001", "accepted"],
        &["triage", "CVE-2026-1001", "accepted", "--reason", "r"],
        &["triage", "CVE-2026-1001", "accepted", "--until", &until],
        &[
            "triage",
            "CVE-2026-1001",
            "accepted",
            "--reason",
            "r",
            "--until",
            &today,
        ],
        &["triage", "CVE-2026-1001", "patched", "--until", &until],
        &["triage", "CVE-2026-1001", "open", "--reason", "r"],
        &["triage", "CVE-2026-1001", "--reason", "r"],
    ] {
        assert!(!s.run_with(args, &[]).ok, "{args:?} should fail");
    }
    assert!(s.store().triage().unwrap().is_empty());
}

#[test]
fn list_hides_handled_findings_until_they_expire() {
    let s = Sandbox::new("list");
    let until = next_month();
    s.run(&["triage", "CVE-2026-1001", "patched"]);
    s.run(&[
        "triage",
        "CVE-2026-1002",
        "accepted",
        "--reason",
        "r",
        "--until",
        &until,
    ]);
    s.store()
        .set_triage("CVE-2026-1003", &expired_acceptance())
        .unwrap();

    let out = s.run(&["list"]);
    assert!(!out.stdout.contains("CVE-2026-1001"), "patched");
    assert!(!out.stdout.contains("CVE-2026-1002"), "accepted");
    assert!(out.stdout.contains("CVE-2026-1003"), "expired: open again");
    assert!(out.stdout.contains("CVE-2026-1004"), "never triaged");
    assert!(out.stderr.contains("2 handled finding(s) hidden"));

    let out = s.run(&["list", "--show-handled"]).stdout;
    let line = |cve| out.lines().find(|l| l.contains(cve)).unwrap();
    assert!(line("CVE-2026-1001").ends_with("(patched)"));
    assert!(line("CVE-2026-1002").ends_with("(accepted)"));
    assert!(!line("CVE-2026-1003").contains("accepted"));

    let json = s.run(&["list", "--json"]).stdout;
    assert!(!json.contains("CVE-2026-1001") && !json.contains("\"triage\""));
    let json = s.run(&["list", "--json", "--show-handled"]).stdout;
    assert!(json.contains("\"triage\": \"patched\""));
    assert!(json.contains("\"cvss_score\": 8.1,"), "scores stay rounded");
}

#[test]
fn update_alerts_on_accepted_findings_that_become_exploited() {
    let s = Sandbox::new("update");
    let until = next_month();
    s.run(&[
        "triage",
        "CVE-2026-1001",
        "accepted",
        "--reason",
        REASON,
        "--until",
        &until,
    ]);
    s.run(&["triage", "CVE-2026-1002", "patched"]);
    s.store()
        .set_triage("CVE-2026-1003", &expired_acceptance())
        .unwrap();

    // KEV is new to this database, so its backlog is a silent baseline. The
    // accepted finding must alert all the same.
    let kev = serve_kev(&["CVE-2026-1001", "CVE-2026-1002"]);
    let update = [
        "update",
        "--source",
        "cisa-kev",
        "--no-enrich",
        "--report-dir",
        "out",
    ];
    let out = s.run_with(&update, &[("UNIVM_KEV_URL", &kev)]);
    assert!(out.ok, "{}", out.stderr);
    let alert = out.stdout.lines().next().unwrap_or_default();
    assert!(
        alert.starts_with("NOW EXPLOITED") && alert.contains("CVE-2026-1001"),
        "{}{}",
        out.stdout,
        out.stderr
    );
    assert!(!out.stdout.contains("CVE-2026-1002"), "patched stays quiet");
    assert!(out.stderr.contains("acceptance of CVE-2026-1003 expired"));

    // The digest can become a public issue: the alert, but no decisions.
    let digest = std::fs::read_to_string(s.0.join("out/title.txt")).unwrap()
        + &std::fs::read_to_string(s.0.join("out/body.md")).unwrap();
    assert!(digest.contains("CVE-2026-1001"));
    for secret in [
        REASON,
        "accept",
        "patched",
        "triage",
        "CVE-2026-1002",
        "CVE-2026-1003",
    ] {
        assert!(!digest.contains(secret), "digest contains {secret:?}");
    }

    // Reported once, and open again.
    let again = s.run_with(&update, &[("UNIVM_KEV_URL", &kev)]);
    assert!(again.ok && again.stdout.is_empty(), "{}", again.stdout);
    assert!(s.run(&["list"]).stdout.contains("CVE-2026-1001"));
}

#[test]
fn update_keeps_handled_changes_out_of_the_digest() {
    let s = Sandbox::new("digest");
    let update = |cves: &[&str], extra: &[&str]| {
        let kev = serve_kev(cves);
        let mut args = vec!["update", "--source", "cisa-kev", "--no-enrich"];
        args.extend(["--report-dir", "out"]);
        args.extend(extra);
        let out = s.run_with(&args, &[("UNIVM_KEV_URL", &kev)]);
        assert!(out.ok, "{}", out.stderr);
        out
    };
    update(&["CVE-2026-1004"], &[]); // baseline
    s.run(&["triage", "CVE-2026-1001", "not-affected"]);

    let out = update(&["CVE-2026-1004", "CVE-2026-1001"], &["--show-handled"]);
    assert!(
        out.stdout.contains("NOW EXPLOITED") && out.stdout.contains("(not-affected)"),
        "the flag shows it in the terminal: {}",
        out.stdout
    );
    assert!(out.stderr.contains("0 need attention"), "{}", out.stderr);
    assert!(!s.0.join("out").exists(), "nothing open changed: no digest");
}

#[test]
fn export_is_the_same_with_and_without_decisions() {
    let s = Sandbox::new("export");
    let before = s.export("before");
    assert_eq!(
        before.keys().collect::<Vec<_>>(),
        ["feed.xml", "findings.json", "pulse.json"]
    );

    let until = next_month();
    s.run(&["triage", "CVE-2026-1001", "patched", "--reason", REASON]);
    s.run(&[
        "triage",
        "CVE-2026-1002",
        "accepted",
        "--reason",
        REASON,
        "--until",
        &until,
    ]);
    s.run(&[
        "triage",
        "CVE-2026-1003",
        "not-affected",
        "--reason",
        REASON,
    ]);
    s.store()
        .set_triage("CVE-2026-1004", &expired_acceptance())
        .unwrap();
    assert_eq!(s.store().triage().unwrap().len(), 4);

    let after = s.export("after");
    assert_eq!(before, after);
    for (name, text) in &after {
        assert!(!text.contains(REASON), "{name} contains the reason");
        assert!(!text.contains(&until), "{name} contains the expiry date");
    }
    assert!(after["feed.xml"].contains("CVE-2026-1001"), "still listed");
}
