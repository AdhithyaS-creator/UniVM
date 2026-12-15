# UniVM — Unified Vulnerability Manager

[![CI](https://github.com/AdhithyaS-creator/UniVM/actions/workflows/ci.yml/badge.svg)](https://github.com/AdhithyaS-creator/UniVM/actions/workflows/ci.yml)

UniVM collects security advisories from IT and OT (operational technology) vendors, converts them into one common format, and reports the ones that need action: **Critical and High severity issues, and anything known to be exploited in the wild**.

> **Status:** early development. Three sources (CISA KEV, Siemens, Cisco), storage, change detection and CVSS/EPSS enrichment work end to end; alerts are next (see [Roadmap](#roadmap)).

## Why

Critical-infrastructure operators run equipment from many vendors: PLCs, HMIs and SCADA systems from Siemens, Schneider Electric or Rockwell, next to IT gear from Cisco, Microsoft or Fortinet. Every vendor publishes advisories on its own portal, in its own format (HTML pages, PDFs, CSAF JSON, RSS), on its own schedule. Central databases like NVD lag behind and usually lack the vendor's specific mitigation.

OT systems often can't be patched quickly, so teams need to know early which advisories affect their equipment, how severe they are, and what the vendor recommends meanwhile. UniVM puts all of that in one place.

## How it works

```
 vendor feeds ──► collectors ──► normaliser ──► dedup + enrichment ──► storage ──► filter / asset match ──► alerts
 (CSAF, RSS,      (one per        (common         (merge same CVE;       (history,    (Critical/High,          (email, RSS,
  HTML, JSON)      source)         Advisory)       NVD CVSS, KEV, EPSS)   status)      known-exploited)          dashboard)
```

- **Collectors** fetch one source each and convert it into the common `Advisory` format. Parsing is separate from fetching so every parser is tested against saved sample files.
- **Fail loudly on format changes.** Each source's format is a typed Rust struct. If a vendor renames or drops a field UniVM relies on, parsing fails with an error instead of quietly producing empty records. Unknown new fields are ignored, so additions don't break anything.
- **One broken source doesn't stop the rest.** Failures are logged per source and the run continues.
- **Actionable = Critical/High *or* known-exploited.** A vulnerability under active attack is reported even if no CVSS score exists yet.

## CSAF sources

Most large vendors now publish advisories in **CSAF** (Common Security Advisory Framework), an OASIS standard JSON format. UniVM discovers and reads them the standard way:

1. Fetch the vendor's `provider-metadata.json`.
2. Follow its distribution: a **ROLIE feed** (Siemens) or a **directory with `changes.csv`** (Cisco). Both list every advisory with its last-updated time.
3. Download advisories updated in the last N days (`--days`, default 30), a few at a time.
4. Parse each document: resolve product IDs through the product tree into readable names, take the highest CVSS score, and order remediations as fix → mitigation → workaround.

Safety checks: only public (TLP:WHITE/CLEAR) feeds are read, and document URLs must be HTTPS on the vendor's own host, so a tampered feed can't send UniVM to other servers. A vendor whose feed suddenly lists nothing is reported as an error, not as "no advisories".

## Storage and findings

`univm update` stores every record in a SQLite database exactly as each source reported it, keyed by (source, ID), so the origin of every piece of information is kept. Rows are never deleted: vendor feeds only list recent advisories, and history matters.

On top of that, records are merged into **one finding per CVE**. The same vulnerability often arrives from several places, and each knows something different:

| Field | Taken from |
|---|---|
| Severity, CVSS | highest reported by any source |
| Known exploited | true if any source says so (e.g. CISA KEV) |
| Vendors | every vendor with its own advisory: a bug in a shared component like nginx can affect Cisco *and* Siemens products |
| Product, description, fix, link | the vendor's own advisory, if there is one |
| Published / first seen | earliest |

After each update UniVM compares findings before and after and reports only what needs attention:

- **NEW**: an actionable finding seen for the first time
- **NOW EXPLOITED**: already known, but a source now reports active exploitation
- **SEVERITY UP**: already known, but its severity was raised

Exploited findings are listed first, then by severity.

## Enrichment

Sources don't always give the full picture, so `univm update` adds two facts per CVE and caches them in the database:

- **CVSS score from the official CVE record**, when no source provided one (CISA's KEV list has no scores). Records come from the CVE Program's [`cvelistV5`](https://github.com/CVEProject/cvelistV5) repository: the score from the CNA (usually the vendor), else one added by CISA ("CISA-ADP"). Each finding records where its score came from. A source's own score always wins over enrichment.
- **EPSS** from [FIRST](https://www.first.org/epss/): the probability that a CVE is exploited in the next 30 days, from a model trained on real exploitation data. When many findings are High or Critical, EPSS ranks which to patch first.

Lookups are cached: missing scores are rechecked every 3 days (CNAs and CISA often add scores later), EPSS is refreshed daily, and at most 500 CVE records are looked up per run (`--max-lookups`). If EPSS is unreachable, UniVM gives up after 3 failed batches and retries next run. The first time a finding gets a score from enrichment does not count as "SEVERITY UP".

## Usage

```bash
cargo run -- update                          # fetch, store in univm.db, show what changed
cargo run -- list --vendor siemens           # stored findings for one vendor
cargo run -- list --all --json               # everything, as JSON
cargo run -- sources                         # list sources
cargo run -- fetch                           # fetch and print only, no database
cargo run -- fetch --vendor cisco --limit 5  # filter by vendor
cargo run -- fetch --source siemens --days 7 # one source, last week only
cargo run -- fetch --json                    # machine-readable output
```

Example (second run on the same day):

```
$ cargo run -- update --source cisa-kev
records: 0 new, 0 updated, 1826 unchanged | findings: 1826 total, 0 need attention
```

Set `RUST_LOG=univm=debug` for more detail.

## Sources

| Source | Type | Status |
|---|---|---|
| CISA Known Exploited Vulnerabilities | JSON | ✅ Working |
| Siemens ProductCERT | CSAF (ROLIE feed) | ✅ Working |
| Cisco PSIRT | CSAF (directory + `changes.csv`) | ✅ Working |
| CVE records (CVSS enrichment) | CVE JSON 5 via `cvelistV5` | ✅ Working |
| FIRST EPSS (exploit probability) | API | ✅ Working |

## Roadmap

- [x] Common advisory model and severity bands
- [x] CISA KEV collector with tests
- [x] CI: formatting, lints, tests
- [x] CSAF 2.0/2.1 parser; Siemens and Cisco sources
- [x] Live source check workflow
- [x] SQLite storage with history; one finding per CVE across sources
- [x] Change detection: new, now-exploited, severity raised
- [x] CVSS enrichment from official CVE records; EPSS scores
- [ ] Email digest (instant alerts for Critical)
- [ ] Scheduled runs on GitHub Actions
- [ ] RSS feed and dashboard on GitHub Pages
- [ ] Asset-inventory matching (only alert on products you own)
- [ ] HTML/PDF scrapers with layout-change detection for vendors without structured feeds

## Development

```bash
cargo test                                 # unit tests (no network needed)
cargo clippy --all-targets -- -D warnings  # lints
cargo fmt                                  # formatting
```

## License

MIT
