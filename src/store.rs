//! SQLite storage for advisories.
//!
//! Every record is stored exactly as a source reported it, keyed by
//! (source, id), so we always know where information came from. Merging the
//! same CVE across sources happens on top of this, in [`crate::findings`].
//!
//! Each row keeps the full advisory as JSON plus a few indexed columns. That
//! keeps the schema simple and lets the advisory format grow without database
//! migrations for every new field. Rows are never deleted: vendor feeds only
//! list recent advisories, and history is part of the point.

use crate::model::Advisory;
use crate::triage::{Decision, Decisions, Status};
use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashMap;
use std::path::Path;

/// Bump when the schema changes, and add a migration step in [`Store::migrate`].
const SCHEMA_VERSION: i32 = 4;

pub struct Store {
    conn: Connection,
}

/// An advisory as stored, with when UniVM first saw it.
#[derive(Debug, Clone)]
pub struct Stored {
    pub advisory: Advisory,
    pub first_seen: DateTime<Utc>,
}

/// What happened to the records passed to [`Store::upsert`].
/// Cached enrichment for one CVE (see [`crate::enrich`]).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Enrichment {
    pub cvss: Option<f32>,
    /// Who provided the score, e.g. "CNA" or "CISA-ADP".
    pub cvss_provider: Option<String>,
    pub cvss_checked: Option<DateTime<Utc>>,
    pub epss: Option<f32>,
    pub epss_percentile: Option<f32>,
    pub epss_checked: Option<DateTime<Utc>>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct UpsertStats {
    pub inserted: usize,
    pub updated: usize,
    pub unchanged: usize,
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let conn = Connection::open(path)
            .with_context(|| format!("opening database {}", path.display()))?;
        Self::init(conn)
    }

    /// An in-memory database, for tests.
    pub fn in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "foreign_keys", true)?;
        let store = Self { conn };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&self) -> Result<()> {
        let version: i32 = self
            .conn
            .pragma_query_value(None, "user_version", |r| r.get(0))?;
        if version > SCHEMA_VERSION {
            bail!(
                "database schema v{version} is newer than this UniVM (v{SCHEMA_VERSION}); upgrade UniVM"
            );
        }
        if version < 1 {
            self.conn.execute_batch(
                "CREATE TABLE advisories (
                     source       TEXT NOT NULL,
                     id           TEXT NOT NULL,
                     cve          TEXT,
                     data         TEXT NOT NULL,   -- full Advisory as JSON
                     first_seen   TEXT NOT NULL,   -- RFC 3339
                     last_seen    TEXT NOT NULL,
                     last_changed TEXT NOT NULL,
                     PRIMARY KEY (source, id)
                 );
                 CREATE INDEX advisories_cve ON advisories(cve);
                 PRAGMA user_version = 1;",
            )?;
        }
        if version < 2 {
            self.conn.execute_batch(
                "CREATE TABLE enrichment (
                     cve             TEXT PRIMARY KEY,
                     cvss            REAL,
                     cvss_provider   TEXT,
                     cvss_checked    TEXT,
                     epss            REAL,
                     epss_percentile REAL,
                     epss_checked    TEXT
                 );
                 PRAGMA user_version = 2;",
            )?;
        }
        if version < 3 {
            self.conn.execute_batch(
                "BEGIN;
                 CREATE TABLE triage (
                     key                TEXT PRIMARY KEY,  -- finding key (CVE, or source/id)
                     status             TEXT NOT NULL,
                     reason             TEXT,
                     expires            TEXT,              -- YYYY-MM-DD, last day covered
                     exploited_when_set INTEGER NOT NULL,
                     decided_at         TEXT NOT NULL      -- RFC 3339
                 );
                 PRAGMA user_version = 3;
                 COMMIT;",
            )?;
        }
        if version < 4 {
            // NULL means unknown: the decision was made before this column.
            self.conn.execute_batch(
                "BEGIN;
                 ALTER TABLE triage ADD COLUMN critical_when_set INTEGER;
                 PRAGMA user_version = 4;
                 COMMIT;",
            )?;
        }
        Ok(())
    }

    /// Insert new records and update changed ones, in one transaction.
    ///
    /// A record counts as changed when any of its content differs from what
    /// is stored (e.g. a vendor raised the severity or added a fix).
    pub fn upsert(&mut self, advisories: &[Advisory], now: DateTime<Utc>) -> Result<UpsertStats> {
        let now = now.to_rfc3339();
        let tx = self.conn.transaction()?;
        let mut stats = UpsertStats::default();
        {
            let mut get =
                tx.prepare("SELECT data FROM advisories WHERE source = ?1 AND id = ?2")?;
            let mut insert = tx.prepare(
                "INSERT INTO advisories (source, id, cve, data, first_seen, last_seen, last_changed)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?5)",
            )?;
            let mut update = tx.prepare(
                "UPDATE advisories SET cve = ?3, data = ?4, last_seen = ?5, last_changed = ?5
                 WHERE source = ?1 AND id = ?2",
            )?;
            let mut touch =
                tx.prepare("UPDATE advisories SET last_seen = ?3 WHERE source = ?1 AND id = ?2")?;

            for a in advisories {
                let data = serde_json::to_string(a)?;
                let cve = a.cves.first();
                let existing: Option<String> = get
                    .query_row(params![a.source, a.id], |r| r.get(0))
                    .optional()?;
                match existing {
                    None => {
                        insert.execute(params![a.source, a.id, cve, data, now])?;
                        stats.inserted += 1;
                    }
                    Some(old) if old != data => {
                        update.execute(params![a.source, a.id, cve, data, now])?;
                        stats.updated += 1;
                    }
                    Some(_) => {
                        touch.execute(params![a.source, a.id, now])?;
                        stats.unchanged += 1;
                    }
                }
            }
        }
        tx.commit()?;
        Ok(stats)
    }

    /// Every stored record.
    pub fn all(&self) -> Result<Vec<Stored>> {
        let mut stmt = self
            .conn
            .prepare("SELECT data, first_seen FROM advisories")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (data, first_seen) = row?;
            out.push(Stored {
                advisory: serde_json::from_str(&data)
                    .context("corrupt advisory JSON in database")?,
                first_seen: DateTime::parse_from_rfc3339(&first_seen)?.with_timezone(&Utc),
            });
        }
        Ok(out)
    }

    /// All cached enrichment, keyed by CVE.
    pub fn enrichment(&self) -> Result<HashMap<String, Enrichment>> {
        let mut stmt = self.conn.prepare(
            "SELECT cve, cvss, cvss_provider, cvss_checked, epss, epss_percentile, epss_checked FROM enrichment",
        )?;
        let ts = |s: Option<String>| -> Option<DateTime<Utc>> {
            s.and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
                .map(|d| d.with_timezone(&Utc))
        };
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<f64>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<f64>>(4)?,
                r.get::<_, Option<f64>>(5)?,
                r.get::<_, Option<String>>(6)?,
            ))
        })?;
        let mut out = HashMap::new();
        for row in rows {
            let (cve, cvss, provider, cvss_checked, epss, pct, epss_checked) = row?;
            out.insert(
                cve,
                Enrichment {
                    cvss: cvss.map(|v| v as f32),
                    cvss_provider: provider,
                    cvss_checked: ts(cvss_checked),
                    epss: epss.map(|v| v as f32),
                    epss_percentile: pct.map(|v| v as f32),
                    epss_checked: ts(epss_checked),
                },
            );
        }
        Ok(out)
    }

    /// Record the result of a CVE-record lookup. `None` means "checked, no
    /// score", so the CVE isn't looked up again until the recheck interval.
    pub fn set_scores(
        &mut self,
        scores: &[(String, Option<crate::enrich::Score>)],
        now: DateTime<Utc>,
    ) -> Result<()> {
        let now = now.to_rfc3339();
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO enrichment (cve, cvss, cvss_provider, cvss_checked) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(cve) DO UPDATE SET cvss = ?2, cvss_provider = ?3, cvss_checked = ?4",
            )?;
            for (cve, score) in scores {
                stmt.execute(params![
                    cve,
                    score.as_ref().map(|s| s.cvss as f64),
                    score.as_ref().map(|s| s.provider.as_str()),
                    now
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn set_epss(&mut self, rows: &[crate::enrich::Epss], now: DateTime<Utc>) -> Result<()> {
        let now = now.to_rfc3339();
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO enrichment (cve, epss, epss_percentile, epss_checked) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(cve) DO UPDATE SET epss = ?2, epss_percentile = ?3, epss_checked = ?4",
            )?;
            for r in rows {
                stmt.execute(params![
                    r.cve,
                    r.probability as f64,
                    r.percentile as f64,
                    now
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// All triage decisions, keyed by finding. Private: see [`crate::triage`].
    pub fn triage(&self) -> Result<Decisions> {
        let mut stmt = self.conn.prepare(
            "SELECT key, status, reason, expires, exploited_when_set, critical_when_set, decided_at
             FROM triage",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, bool>(4)?,
                r.get::<_, Option<bool>>(5)?,
                r.get::<_, String>(6)?,
            ))
        })?;
        let mut out = Decisions::new();
        for row in rows {
            let (key, status, reason, expires, exploited_when_set, critical_when_set, decided_at) =
                row?;
            let decision = Decision {
                status: Status::parse(&status)
                    .with_context(|| format!("unknown triage status {status:?} for {key}"))?,
                reason,
                expires: expires.map(|d| d.parse()).transpose()?,
                exploited_when_set,
                critical_when_set,
                decided_at: DateTime::parse_from_rfc3339(&decided_at)?.with_timezone(&Utc),
            };
            out.insert(key, decision);
        }
        Ok(out)
    }

    /// Record a decision, replacing any earlier one for the same finding.
    pub fn set_triage(&mut self, key: &str, d: &Decision) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO triage
                 (key, status, reason, expires, exploited_when_set, critical_when_set,
                  decided_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                key,
                d.status.as_str(),
                d.reason,
                d.expires.map(|e| e.to_string()),
                d.exploited_when_set,
                d.critical_when_set,
                d.decided_at.to_rfc3339()
            ],
        )?;
        Ok(())
    }

    /// Forget the decision, making the finding open again.
    pub fn clear_triage(&mut self, key: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM triage WHERE key = ?1", params![key])?;
        Ok(())
    }

    /// Sources that have stored at least one record.
    pub fn sources(&self) -> Result<std::collections::BTreeSet<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT source FROM advisories")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn count(&self) -> Result<usize> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM advisories", [], |r| {
                r.get::<_, i64>(0)
            })? as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;
    use chrono::{NaiveDate, TimeZone};

    fn adv(source: &str, id: &str, severity: Severity) -> Advisory {
        Advisory {
            id: id.into(),
            source: source.into(),
            cves: vec![id.into()],
            vendor: "V".into(),
            product: "P".into(),
            affected_products: vec!["P 1.0".into()],
            title: "t".into(),
            description: "d".into(),
            severity: Some(severity),
            cvss_score: None,
            known_exploited: false,
            mitigation: None,
            published: None,
            url: None,
        }
    }

    fn t(day: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, day, 0, 0, 0).unwrap()
    }

    #[test]
    fn insert_unchanged_update() {
        let mut s = Store::in_memory().unwrap();
        let a = adv("x", "CVE-2026-1", Severity::High);
        let b = adv("x", "CVE-2026-2", Severity::High);

        let st = s.upsert(&[a.clone(), b.clone()], t(1)).unwrap();
        assert_eq!(
            st,
            UpsertStats {
                inserted: 2,
                updated: 0,
                unchanged: 0
            }
        );

        let mut a2 = a.clone();
        a2.severity = Some(Severity::Critical);
        let st = s.upsert(&[a2, b], t(2)).unwrap();
        assert_eq!(
            st,
            UpsertStats {
                inserted: 0,
                updated: 1,
                unchanged: 1
            }
        );

        let all = s.all().unwrap();
        assert_eq!(all.len(), 2);
        let stored_a = all.iter().find(|r| r.advisory.id == "CVE-2026-1").unwrap();
        assert_eq!(stored_a.advisory.severity, Some(Severity::Critical));
        assert_eq!(
            stored_a.first_seen,
            t(1),
            "first_seen must not move on update"
        );
    }

    #[test]
    fn lists_sources() {
        let mut s = Store::in_memory().unwrap();
        assert!(s.sources().unwrap().is_empty());
        s.upsert(
            &[
                adv("a", "CVE-2026-1", Severity::High),
                adv("b", "CVE-2026-2", Severity::High),
            ],
            t(1),
        )
        .unwrap();
        assert_eq!(
            s.sources().unwrap().into_iter().collect::<Vec<_>>(),
            vec!["a", "b"]
        );
    }

    #[test]
    fn same_id_from_different_sources_is_kept_separately() {
        let mut s = Store::in_memory().unwrap();
        s.upsert(
            &[
                adv("a", "CVE-2026-1", Severity::High),
                adv("b", "CVE-2026-1", Severity::High),
            ],
            t(1),
        )
        .unwrap();
        assert_eq!(s.count().unwrap(), 2);
    }

    #[test]
    fn reopening_a_file_keeps_data() {
        let dir = std::env::temp_dir().join(format!("univm-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.db");
        {
            let mut s = Store::open(&path).unwrap();
            s.upsert(&[adv("x", "CVE-2026-1", Severity::High)], t(1))
                .unwrap();
        }
        let s = Store::open(&path).unwrap();
        assert_eq!(s.count().unwrap(), 1);
        drop(s); // close the file: Windows can't delete an open one
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn enrichment_roundtrip_and_partial_updates() {
        use crate::enrich::{Epss, Score};
        let mut s = Store::in_memory().unwrap();
        s.set_scores(
            &[
                (
                    "CVE-2026-1".into(),
                    Some(Score {
                        cvss: 9.8,
                        provider: "CNA".into(),
                    }),
                ),
                ("CVE-2026-2".into(), None),
            ],
            t(1),
        )
        .unwrap();
        s.set_epss(
            &[Epss {
                cve: "CVE-2026-1".into(),
                probability: 0.5,
                percentile: 0.99,
            }],
            t(2),
        )
        .unwrap();

        let e = s.enrichment().unwrap();
        let one = &e["CVE-2026-1"];
        assert_eq!(one.cvss, Some(9.8));
        assert_eq!(one.cvss_provider.as_deref(), Some("CNA"));
        assert_eq!(
            one.cvss_checked,
            Some(t(1)),
            "EPSS update must not touch the score"
        );
        assert_eq!(one.epss, Some(0.5));
        assert_eq!(one.epss_checked, Some(t(2)));
        let two = &e["CVE-2026-2"];
        assert_eq!(two.cvss, None);
        assert_eq!(
            two.cvss_checked,
            Some(t(1)),
            "a checked-but-empty lookup is remembered"
        );
    }

    #[test]
    fn migrates_v1_database() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE advisories (source TEXT NOT NULL, id TEXT NOT NULL, cve TEXT, data TEXT NOT NULL,
               first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, last_changed TEXT NOT NULL,
               PRIMARY KEY (source, id));
             PRAGMA user_version = 1;",
        )
        .unwrap();
        let s = Store::init(conn).unwrap();
        assert!(s.enrichment().unwrap().is_empty());
    }

    #[test]
    fn upgrades_a_v2_file_without_losing_data() {
        let dir = std::env::temp_dir().join(format!("univm-v2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v2.db");
        let a = adv("x", "CVE-2026-1", Severity::High);
        {
            // A database exactly as version 2 created it, with data.
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE advisories (source TEXT NOT NULL, id TEXT NOT NULL, cve TEXT, data TEXT NOT NULL,
                   first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, last_changed TEXT NOT NULL,
                   PRIMARY KEY (source, id));
                 CREATE INDEX advisories_cve ON advisories(cve);
                 CREATE TABLE enrichment (cve TEXT PRIMARY KEY, cvss REAL, cvss_provider TEXT, cvss_checked TEXT,
                   epss REAL, epss_percentile REAL, epss_checked TEXT);
                 PRAGMA user_version = 2;",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO advisories VALUES ('x', 'CVE-2026-1', 'CVE-2026-1', ?1, ?2, ?2, ?2)",
                params![serde_json::to_string(&a).unwrap(), t(1).to_rfc3339()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO enrichment (cve, cvss, cvss_provider) VALUES ('CVE-2026-1', 9.8, 'CNA')",
                [],
            )
            .unwrap();
        }

        let decision = Decision::new(
            Status::Accepted,
            Some("isolated"),
            NaiveDate::from_ymd_opt(2026, 2, 1),
            crate::triage::Risk {
                exploited: true,
                critical: false,
            },
            t(2),
        )
        .unwrap();
        // The first open upgrades; the second finds an upgraded database.
        for reopened in [false, true] {
            let mut s = Store::open(&path).unwrap();
            let all = s.all().unwrap();
            assert_eq!(all.len(), 1);
            assert_eq!(all[0].advisory, a);
            assert_eq!(all[0].first_seen, t(1));
            assert_eq!(s.enrichment().unwrap()["CVE-2026-1"].cvss, Some(9.8));
            if reopened {
                assert_eq!(s.triage().unwrap()["CVE-2026-1"], decision);
                s.clear_triage("CVE-2026-1").unwrap();
                assert!(s.triage().unwrap().is_empty());
            } else {
                assert!(s.triage().unwrap().is_empty(), "everything starts open");
                s.set_triage("CVE-2026-1", &decision).unwrap();
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn upgrades_a_v3_file_without_losing_decisions() {
        let conn = Connection::open_in_memory().unwrap();
        // The triage table exactly as version 3 created it, with a decision.
        conn.execute_batch(
            "CREATE TABLE triage (key TEXT PRIMARY KEY, status TEXT NOT NULL, reason TEXT, expires TEXT,
               exploited_when_set INTEGER NOT NULL, decided_at TEXT NOT NULL);
             INSERT INTO triage VALUES
               ('CVE-2026-1', 'accepted', 'isolated', '2026-02-01', 1, '2026-01-02T00:00:00+00:00');
             PRAGMA user_version = 3;",
        )
        .unwrap();
        let mut s = Store::init(conn).unwrap();
        let d = s.triage().unwrap().remove("CVE-2026-1").unwrap();
        assert_eq!(d.status, Status::Accepted);
        assert_eq!(d.reason.as_deref(), Some("isolated"));
        assert_eq!(d.expires, NaiveDate::from_ymd_opt(2026, 2, 1));
        assert!(d.exploited_when_set);
        assert_eq!(d.critical_when_set, None, "unknown, not guessed");

        for critical in [Some(true), Some(false)] {
            let d = Decision {
                critical_when_set: critical,
                ..d.clone()
            };
            s.set_triage("CVE-2026-1", &d).unwrap();
            assert_eq!(s.triage().unwrap()["CVE-2026-1"], d);
        }
    }

    #[test]
    fn refuses_newer_schema() {
        let conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "user_version", 99).unwrap();
        assert!(Store::init(conn).is_err());
    }
}
