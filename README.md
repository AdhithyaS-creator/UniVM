# UniVM — Unified Vulnerability Manager

[![CI](https://github.com/AdhithyaS-creator/UniVM/actions/workflows/ci.yml/badge.svg)](https://github.com/AdhithyaS-creator/UniVM/actions/workflows/ci.yml)

UniVM collects security advisories from IT and OT (operational technology) vendors, converts them into one common format, and reports the ones that need action: **Critical and High severity issues, and anything known to be exploited in the wild**.

> **Status:** early development. The CISA Known Exploited Vulnerabilities source works end to end; vendor sources, storage and alerts are in progress (see [Roadmap](#roadmap)).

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

## Usage

```bash
cargo run -- sources                         # list sources
cargo run -- fetch                           # newest actionable advisories
cargo run -- fetch --vendor cisco --limit 5  # filter by vendor
cargo run -- fetch --json                    # machine-readable output
```

Example:

```
$ cargo run -- fetch --vendor cisco --limit 3
2026-12-09  CVE-2026-131530  -        EXPLOITED Cisco Secure Email Gateway
2026-11-20  CVE-2026-76466   -        EXPLOITED Cisco Expressway Series
2026-11-10  CVE-2026-20320   -        EXPLOITED Cisco BroadWorks
```

Set `RUST_LOG=univm=debug` for more detail.

## Sources

| Source | Type | Status |
|---|---|---|
| CISA Known Exploited Vulnerabilities | JSON | ✅ Working |
| Siemens ProductCERT | CSAF | Planned |
| Cisco PSIRT | CSAF / RSS | Planned |
| NVD (CVSS enrichment) | API | Planned |
| FIRST EPSS (exploit probability) | API | Planned |

## Roadmap

- [x] Common advisory model and severity bands
- [x] CISA KEV collector with tests
- [x] CI: formatting, lints, tests
- [ ] Siemens and Cisco CSAF collectors
- [ ] SQLite storage with history and de-duplication
- [ ] NVD and EPSS enrichment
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
