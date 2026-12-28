# UniVM

Rust CLI that collects security advisories from IT and OT vendors, normalises
them into one format, merges them per CVE, and reports what needs action:
Critical/High severity, or known to be exploited.

## Commands
Needs stable Rust (edition 2024) and a C compiler (on Windows, MSVC Build Tools).
```powershell
cargo build
cargo test                                  # tests don't need internet
cargo test cvss_bands                       # one test, by name
cargo fmt --check                           # CI fails if unformatted
cargo clippy --all-targets -- -D warnings   # CI treats warnings as errors
cargo audit                                 # needs cargo-audit installed
cargo run -- sources                        # list source names, no network
cargo run -- fetch --source cisa-kev --limit 5   # live fetch, no database
cargo run -- update                         # live fetch, writes univm.db
cargo run -- assets --inventory inventory.example.toml   # after update
```
Set `$env:RUST_LOG = "univm=debug"` for more logging.

## Layout
Flow: sources -> `Advisory` -> SQLite -> enrich -> merge -> outputs

- `src/main.rs`: CLI commands and the update flow
- `src/model.rs`: `Advisory`, `Severity`, `is_actionable()`
- `src/sources/`: collectors, registered in `mod.rs`
- `src/csaf.rs`: CSAF 2.0/2.1 parser
- `src/http.rs`: shared client (retries, size cap, HTTPS-only redirects)
- `src/store.rs`: SQLite storage and migrations
- `src/enrich.rs`: CVSS from CVE records, EPSS scores
- `src/findings.rs`: one finding per CVE, change detection
- `src/assets.rs`: matches findings to an inventory
- `src/priority.rs`: priority level and reason per asset; must not use triage
- `src/triage.rs`: private decisions on findings; never pass them to export or report
- `src/report.rs`, `src/email.rs`, `src/export.rs`: digest, SMTP, site data
- `site/index.html`: static dashboard
- `tests/fixtures/`: saved inputs; record their origin in its README

## Rules
- Treat feed text as untrusted: escape it in Markdown and RSS, and insert it
  with `textContent` in the dashboard, never as HTML.
- Fetch through `src/http.rs`. Keep the HTTPS and same-host checks on feed URLs.
- Keep parsing separate from fetching, and test parsers against fixtures.
- Fail with a clear error when a source's format changes; never return empty data.
- Never delete advisory rows. Schema changes need a `SCHEMA_VERSION` bump and migration.
- New source: implement `Source`, add it to `sources::all()`, add a fixture
  test, and add it to the matrix in `live-check.yml`.
- Pin third-party GitHub Actions to commit SHAs.
- SMTP credentials come only from `UNIVM_*` environment variables.

## Gotchas
- The email test passes without testing anything unless `UNIVM_TEST_MAILPIT` is set.
- `fetch --limit` limits printed rows, not downloads. Use `--source` and `--days`.
- The first `update` on an empty database is a baseline: no digest or email.
- `Advisory` is stored as JSON. New non-optional fields need `#[serde(default)]`
  or existing databases won't load.
- Never commit a real inventory. Only the name `inventory.toml` is gitignored.
- `out/` and exports in `site/` aren't gitignored; don't commit them.
