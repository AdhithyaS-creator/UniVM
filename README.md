# UniVM — Unified Vulnerability Manager

[![CI](https://github.com/AdhithyaS-creator/UniVM/actions/workflows/ci.yml/badge.svg)](https://github.com/AdhithyaS-creator/UniVM/actions/workflows/ci.yml)
[![Update](https://github.com/AdhithyaS-creator/UniVM/actions/workflows/update.yml/badge.svg)](https://github.com/AdhithyaS-creator/UniVM/actions/workflows/update.yml)

**Live dashboard: https://adhithyas-creator.github.io/UniVM/** · [RSS feed](https://adhithyas-creator.github.io/UniVM/feed.xml) · [Alerts](https://github.com/AdhithyaS-creator/UniVM/issues?q=label%3Aunivm-alert)

UniVM collects security advisories from IT and OT (operational technology) vendors, converts them into one common format, and reports the ones that need action: **Critical and High severity issues, and anything known to be exploited in the wild**.

> **Status:** runs automatically every 6 hours on GitHub Actions, posts new alerts as [issues](https://github.com/AdhithyaS-creator/UniVM/issues?q=label%3Aunivm-alert), and publishes a [dashboard](https://adhithyas-creator.github.io/UniVM/) and [RSS feed](https://adhithyas-creator.github.io/UniVM/feed.xml). Sources: CISA KEV, CISA ICS advisories (dozens of OT vendors), Siemens, Cisco, Schneider Electric, Fortinet, and Moxa (HTML scraper); enrichment: CVE records and EPSS.

[![UniVM dashboard](https://adhithyas-creator.github.io/UniVM/screenshot.png)](https://adhithyas-creator.github.io/UniVM/)

## Why

Critical-infrastructure operators run equipment from many vendors: PLCs, HMIs and SCADA systems from Siemens, Schneider Electric or Rockwell, next to IT gear from Cisco, Microsoft or Fortinet. Every vendor publishes advisories on its own portal, in its own format (HTML pages, PDFs, CSAF JSON, RSS), on its own schedule. Central databases like NVD lag behind and usually lack the vendor's specific mitigation.

OT systems often can't be patched quickly, so teams need to know early which advisories affect their equipment, how severe they are, and what the vendor recommends meanwhile. UniVM puts all of that in one place.

## How it works

```mermaid
flowchart LR
    subgraph Sources
        KEV["CISA KEV<br/>(JSON)"]
        ICS["CISA ICS advisories<br/>(CSAF · many OT vendors)"]
        SIE["Siemens<br/>(CSAF · ROLIE feed)"]
        CIS["Cisco · Schneider<br/>(CSAF · changes.csv)"]
        FTN["Fortinet<br/>(RSS → CSAF)"]
        MOX["Moxa<br/>(HTML scraper)"]
    end
    subgraph UniVM
        COL["Collectors<br/>retry · backoff · size cap<br/>HTTPS same-host checks"]
        NORM["Normalise<br/>one Advisory format"]
        DB[("SQLite<br/>history per source")]
        ENR["Enrich<br/>CVSS from CVE records<br/>EPSS from FIRST"]
        MERGE["Merge per CVE<br/>+ change detection"]
    end
    subgraph Outputs
        ISS["GitHub issue<br/>digest"]
        MAIL["Email<br/>(optional)"]
        WEB["Dashboard<br/>(GitHub Pages)"]
        RSS["RSS feed"]
    end
    KEV & ICS & SIE & CIS & FTN & MOX --> COL --> NORM --> DB --> MERGE
    ENR <--> DB
    MERGE --> ISS & MAIL & WEB & RSS
```

- **Collectors** fetch one source each and convert it into the common `Advisory` format. Parsing is separate from fetching so every parser is tested against saved sample files.
- **Resilient fetching.** Every request goes through one client that retries rate limits (429) and temporary errors (5xx, timeouts) with exponential backoff and jitter, honouring the server's `Retry-After`; caps response size at 64 MB; and refuses redirects to non-HTTPS URLs.
- **Fail loudly on format changes.** Each source's format is a typed Rust struct. If a vendor renames or drops a field UniVM relies on, parsing fails with an error instead of quietly producing empty records. Unknown new fields are ignored, so additions don't break anything.
- **One broken source doesn't stop the rest.** Failures are logged per source, the run continues, and scheduled runs flag them as warnings.
- **Actionable = Critical/High *or* known-exploited.** A vulnerability under active attack is reported even if no CVSS score exists yet.

## CSAF sources

Most large vendors now publish advisories in **CSAF** (Common Security Advisory Framework), an OASIS standard JSON format. UniVM discovers and reads them the standard way:

1. Fetch the vendor's `provider-metadata.json`.
2. Follow its distribution: a **ROLIE feed** (Siemens) or a **directory with `changes.csv`** (Cisco, CISA). Both list every advisory with its last-updated time.
3. Download advisories updated in the last N days (`--days`, default 30), a few at a time.
4. Parse each document: resolve product IDs through the product tree into readable names, take the highest CVSS score, and order remediations as fix → mitigation → workaround. For coordinators that publish for many vendors (CISA), the vendor is read from each document's product tree; when a vendor's own advisory and CISA's copy cover the same CVE, the vendor's text is preferred.

Safety checks: only public (TLP:WHITE/CLEAR) feeds are read, and document URLs must be HTTPS on the vendor's own host, so a tampered feed can't send UniVM to other servers. A vendor whose feed suddenly lists nothing is reported as an error, not as "no advisories".

## Scraping vendors without CSAF

Not every vendor publishes machine-readable advisories. Moxa (industrial networking) only has web pages, so UniVM scrapes them:

1. The advisory list page: a table of the newest advisories (ID, title, last updated).
2. Each recent advisory page: a summary block (ID, release date), a **Vulnerability Scoring Details** table (CVE, CVSS, severity) and an **Affected Products and Solutions** table (product series, affected versions such as "Firmware v2.3 and earlier", fix).

**Layout-change detection.** A scraper that silently returns nothing after a site redesign is worse than no scraper. Every page is checked for those landmarks; a missing one is an error naming what's missing ("no vulnerability scoring table"), the advisory is skipped, and if *every* page fails the source fails, which shows up as a warning on the scheduled run. Tables are found by what their headers say (case-insensitive), not by position, so reordered columns or capitalisation changes don't break parsing. Tests mutate saved real pages (renamed headings, removed tables) to check that each change is detected.

Some vendors that look like scraping targets turned out not to need it: Schneider Electric publishes CSAF, and Fortinet's RSS feed links to a CSAF document per advisory. Vendors that block automated access (Rockwell Automation) or didn't respond (ABB) are covered through CISA's ICS advisories instead of working around their blocking.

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

## Triage

Record a decision on a finding, and it stops asking for attention:

```bash
cargo run -- triage CVE-2026-1234                 # show the current status
cargo run -- triage CVE-2026-1234 patched         # the fix is installed
cargo run -- triage CVE-2026-1234 not-affected --reason "Feature disabled"
cargo run -- triage CVE-2026-1234 accepted --reason "Isolated network" --until 2027-03-31
cargo run -- triage CVE-2026-1234 open            # clear the decision
```

| Status | Meaning | Comes back when |
|---|---|---|
| `open` | no decision yet (default) | |
| `patched` | the fix is installed | you change it |
| `not-affected` | it doesn't apply to you | you change it |
| `accepted` | you accept the risk for now; needs a reason and an end date | the date passes, it becomes known-exploited, or its severity rises to Critical |

`list`, `assets`, `update` and email digests leave handled findings out. Add `--show-handled` to `list`, `assets` or `update` to see them in the terminal. An accepted finding that becomes exploited is reported as NOW EXPLOITED, and one that rises to Critical as SEVERITY UP. One that expires returns to `list`, and `update` prints a reminder until you decide again.

**Decisions stay private.** They are stored only in your local database. `export` ignores them, so the dashboard, RSS feed and `pulse.json` are the same with or without them. The scheduled GitHub workflow has its own database and can't see your decisions, so it still opens issues for findings you handled locally.

Databases from earlier versions are upgraded in place the first time they are opened. Older UniVM versions can't open an upgraded database. Acceptances made before UniVM recorded severity return to open if the finding is Critical now, because it may not have been when you accepted it; `update` reminds you to decide again.

## Enrichment

Sources don't always give the full picture, so `univm update` adds two facts per CVE and caches them in the database:

- **CVSS score from the official CVE record**, when no source provided one (CISA's KEV list has no scores). Records come from the CVE Program's [`cvelistV5`](https://github.com/CVEProject/cvelistV5) repository: the score from the CNA (usually the vendor), else one added by CISA ("CISA-ADP"). Each finding records where its score came from. A source's own score always wins over enrichment.
- **EPSS** from [FIRST](https://www.first.org/epss/): the probability that a CVE is exploited in the next 30 days, from a model trained on real exploitation data. When many findings are High or Critical, EPSS ranks which to patch first.

Lookups are cached: missing scores are rechecked every 3 days (CNAs and CISA often add scores later), EPSS is refreshed daily, and at most 500 CVE records are looked up per run (`--max-lookups`). If EPSS is unreachable, UniVM gives up after 3 failed batches and retries next run. The first time a finding gets a score from enrichment does not count as "SEVERITY UP".

## Alerts

After each run, findings that need attention (NEW, NOW EXPLOITED, SEVERITY UP) go into one digest, most urgent first:

- **GitHub issues.** The scheduled workflow posts the digest as an issue labelled [`univm-alert`](https://github.com/AdhithyaS-creator/UniVM/issues?q=label%3Aunivm-alert). Watch the repository to receive them by email from GitHub.
- **Email (optional).** Set the SMTP environment variables below and pass `--email`. In GitHub Actions, add them as repository secrets; without them email is simply skipped.

The first run with an empty database only records a **baseline** and sends nothing; otherwise the first digest would list thousands of existing issues. The same applies when a new source is added later: its existing advisories become part of the baseline, and only what it publishes afterwards is reported.

Digest text comes from third-party feeds, so it is treated as untrusted: Markdown is escaped (no injected links, images or broken tables), `@mentions` are neutralised so a feed can't ping GitHub users, only HTTPS links are kept, and length is capped.

| Variable | Example |
|---|---|
| `UNIVM_SMTP_HOST` | `smtp.gmail.com` (email is off without it) |
| `UNIVM_SMTP_PORT` | `587` (default for STARTTLS) |
| `UNIVM_SMTP_SECURITY` | `starttls` (default), `tls`, or `none` (local test servers only) |
| `UNIVM_SMTP_USER`, `UNIVM_SMTP_PASSWORD` | account and app password |
| `UNIVM_EMAIL_FROM` | `UniVM <alerts@example.com>` |
| `UNIVM_EMAIL_TO` | `a@example.com, b@example.com` |

Email delivery is tested in CI against a throwaway [Mailpit](https://mailpit.axllent.org/) SMTP server.

## Asset matching

Without an inventory, UniVM reports everything serious from its sources. With one, it shows **which findings affect equipment you own**. The demo uses a fictional water-treatment plant, [`inventory.example.toml`](inventory.example.toml): real product names and order numbers, made-up plant.

```toml
[[asset]]
name = "Filtration PLC (MFP controller)"
vendor = "Siemens"
product = "SIMATIC S7-1500 CPU 1518-4 PN/DP MFP"
ids = ["6ES7518-4AX00-1AB0"]   # optional: exact order numbers
version = "3.1.7"              # optional: drops advisories that don't apply
criticality = "high"           # optional: high, medium (default) or low
```

Each finding's affected-product names are compared with each asset in three layers:

1. **Exact**: one of the asset's identifiers (e.g. a Siemens order number) appears in the vendor's product name. If the asset has identifiers and the vendor names a *different* order number, it's a different hardware variant and doesn't match.
2. **Likely**: same vendor, and after removing filler words and the vendor name, one product name's words are contained in the other's. This covers both specific entries ("SCALANCE XR552-12M (…)") and generic ones (CISA's "Windows" for an asset "Windows Server 2022").
3. **Version**: if the asset's version is given, the vendor's version conditions are checked, in every notation seen in real advisories: comparators (`< V4.2`, `>= V3.1.7`, `: <=10.97.3`), branch ranges (`V3.20 < V3.20.17.1`), [VERS](https://github.com/package-url/vers-spec) (`vers:intdot/>=7.80|<11.0`, `vers:all/*`), "Versions prior to 2.36.3", "versions 13.8.1 – 13.8.2", "v2.3 and earlier", "4.0 or later", "All versions", `< V17 Update 9`, and explicit versions (`Cisco IOS XE Software 16.7.1`, `NX-OS 10.6(3)`). Advisories that clearly don't apply to that version are dropped.

Matches are labelled honestly: "likely" or "confirm version" means a human should check, for example when CISA's generic name "IOS" could mean classic IOS or IOS XE.

```bash
cargo run -- assets --inventory inventory.example.toml      # what affects each asset
cargo run -- products --vendor siemens --search s7-1500     # exact vendor names, for writing an inventory
cargo run -- update --inventory my.toml --assets-only       # only alert on changes that affect your assets
```

With an inventory, alerts get a "Your assets" column, and the dashboard shows an asset panel: click an asset to see what affects it, most urgent first.

### Priority

Each finding gets a priority on each asset it affects. The first row that fits decides:

| Finding | High-criticality asset | Medium | Low |
|---|---|---|---|
| Known-exploited | **act now** | soon | soon |
| EPSS 10% or more | soon | soon | scheduled |
| Critical severity | soon | scheduled | scheduled |
| High severity | scheduled | scheduled | monitor |
| Anything else | monitor | monitor | monitor |

- **act now**: fix or contain it today. **soon**: don't wait for planned maintenance. **scheduled**: fix it in the next maintenance window. **monitor**: nothing to do yet.
- Levels are named instead of scored, so each one can be explained in a line, such as `exploited, on a high-criticality asset`.
- `confirm version` in the reason means the installed version couldn't be checked against the vendor's data. `matched by name` means the version is affected, but the product was matched by name rather than order number. Neither lowers the level.
- `criticality` must be exactly `high`, `medium` or `low`; anything else is an error. If it's missing, it counts as medium and the reason says `criticality not set`.

`assets` shows Critical, High and exploited findings, plus anything else above "monitor". Add `--all` for the rest.

## Dashboard and RSS feed

Every scheduled run publishes to GitHub Pages:

- **[Dashboard](https://adhithyas-creator.github.io/UniVM/)**: every finding, searchable and filterable by vendor, severity, source and exploited status, ranked exploited → severity → EPSS. Click a row for the fix, advisory link, score source and the sources that reported it. A single static page with no external scripts.
- **[RSS feed](https://adhithyas-creator.github.io/UniVM/feed.xml)**: the 50 newest actionable findings, for any feed reader.
- **[pulse.json](https://adhithyas-creator.github.io/UniVM/pulse.json)**: an 8 KB summary (headline counts, the 60 newest exploited or critical findings, the 10 newest scored ones from industrial vendors, new findings per day) for embedding. My [portfolio](https://adhithyas-creator.github.io) uses it for its live feed.

`univm export --out site` writes the data behind them (`findings.json`, `feed.xml`, `pulse.json`). Feed text is untrusted, so the dashboard only inserts it as text (never HTML), creates only `https://` links, and sets a restrictive Content Security Policy; the RSS feed escapes everything as XML.

## Running on GitHub

The [Update workflow](.github/workflows/update.yml) runs every 6 hours, and on demand with **Run workflow** in the Actions tab (or `gh workflow run update.yml`). It restores the database from the previous run, runs `univm update`, posts any digest as an issue, publishes the dashboard and feed, and saves the database for next time. Each run's page shows a summary of what it found.

## Usage

```bash
cargo run -- update                          # fetch, store in univm.db, show what changed
cargo run -- update --report-dir out --email # also write a digest (and email it, if configured)
cargo run -- list --vendor siemens           # stored findings for one vendor
cargo run -- list --all --json               # everything, as JSON
cargo run -- list --show-handled             # include findings you have triaged
cargo run -- triage CVE-2026-1234 patched    # record a decision on a finding
cargo run -- export --out site               # dashboard data + RSS feed (open site/index.html via a local web server)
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
| Schneider Electric CPCERT | CSAF (directory + `changes.csv`) | ✅ Working |
| Fortinet PSIRT | RSS feed linking to CSAF documents | ✅ Working |
| Moxa | **HTML scraper** (no machine-readable feed) | ✅ Working |
| CISA ICS advisories: Schneider Electric, Rockwell Automation, ABB, Hitachi Energy, Mitsubishi Electric, Johnson Controls, WAGO, medical devices and more | CSAF (directory in [`cisagov/CSAF`](https://github.com/cisagov/CSAF)) | ✅ Working |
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
- [x] Digest of changes as GitHub issues; optional email (tested against a local SMTP server)
- [x] Scheduled runs on GitHub Actions, database kept between runs
- [x] Dashboard and RSS feed on GitHub Pages
- [x] Asset-inventory matching: order numbers, product names and version ranges
- [x] Retries with backoff, response size cap, HTTPS-only redirects
- [x] Supply-chain hardening: SHA-pinned actions, cargo-audit, Dependabot
- [x] CISA ICS advisories: dozens of OT vendors via CSAF
- [x] Schneider Electric (CSAF), Fortinet (RSS → CSAF), Moxa (HTML scraper with layout-change detection)
- [x] Priority per asset: act now, soon, scheduled or monitor, with the reason
- [x] Triage: patched, accepted (with expiry) and not-affected, kept in the local database

## Development

```bash
cargo test                                 # unit tests (no network needed)
cargo clippy --all-targets -- -D warnings  # lints
cargo fmt                                  # formatting
cargo audit                                # known vulnerabilities in dependencies
```

CI runs formatting, lints and tests on every push, an email delivery test against a local Mailpit server, and `cargo audit` against the RustSec advisory database (also weekly, since new advisories appear without code changes). All third-party GitHub Actions are pinned to commit SHAs, and Dependabot proposes dependency and action updates weekly.

## License

MIT
