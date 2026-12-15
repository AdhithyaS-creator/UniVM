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
use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;

/// Bump when the schema changes, and add a migration step in [`Store::migrate`].
const SCHEMA_VERSION: i32 = 1;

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
    use chrono::TimeZone;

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
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refuses_newer_schema() {
        let conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "user_version", 99).unwrap();
        assert!(Store::init(conn).is_err());
    }
}
