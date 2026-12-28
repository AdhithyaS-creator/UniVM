//! UniVM — Unified Vulnerability Manager.

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Duration as Age, NaiveDate, Utc};
use clap::{Parser, Subcommand};
use std::collections::BTreeMap;
use std::path::PathBuf;
use univm::assets::{self, Inventory};
use univm::email::{self, EmailConfig};
use univm::enrich;
use univm::findings::{self, ChangeKind, Finding};
use univm::model::Advisory;
use univm::priority::Level;
use univm::report::Digest;
use univm::sources;
use univm::store::Store;
use univm::triage::{self, Decision, Risk, Status, Watched};

#[derive(Parser)]
#[command(name = "univm", version, about = "Unified Vulnerability Manager")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Args)]
struct FetchOpts {
    /// Only fetch from this source (see `univm sources`).
    #[arg(long)]
    source: Option<String>,
    /// For vendor feeds, only download advisories updated in the last N days.
    #[arg(long, default_value_t = 30)]
    days: i64,
}

#[derive(clap::Args)]
struct OutputOpts {
    /// Only show this vendor (case-insensitive).
    #[arg(long)]
    vendor: Option<String>,
    /// Maximum number of rows to print.
    #[arg(long, default_value_t = 20)]
    limit: usize,
    /// Print JSON instead of a table.
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Fetch, store, enrich, and report what is new or escalated since the last run.
    Update {
        /// Database file.
        #[arg(long, default_value = "univm.db")]
        db: PathBuf,
        #[command(flatten)]
        fetch: FetchOpts,
        #[command(flatten)]
        output: OutputOpts,
        /// Skip CVSS and EPSS enrichment.
        #[arg(long)]
        no_enrich: bool,
        /// Maximum CVE records to look up per run (for findings without a score).
        #[arg(long, default_value_t = 500)]
        max_lookups: usize,
        /// Write a digest of what changed to this directory (title.txt and
        /// body.md), e.g. for posting as a GitHub issue. Nothing is written
        /// when nothing changed or on the first (baseline) run.
        #[arg(long)]
        report_dir: Option<PathBuf>,
        /// Also email the digest, if SMTP is configured (see README).
        #[arg(long)]
        email: bool,
        /// Asset inventory (TOML); marks which changes affect your assets.
        #[arg(long)]
        inventory: Option<PathBuf>,
        /// With --inventory: only report changes that affect your assets.
        #[arg(long, requires = "inventory")]
        assets_only: bool,
        /// Also print changes on findings you have handled (see `univm triage`).
        /// They are never added to the digest.
        #[arg(long)]
        show_handled: bool,
    },
    /// Show or set your decision on a finding. Decisions stay in the local
    /// database and are never exported.
    Triage {
        /// CVE ID, or the key `univm list` prints for findings without one.
        cve: String,
        /// New status; leave out to show the current one.
        status: Option<Status>,
        /// Why (required for accepted).
        #[arg(long, requires = "status")]
        reason: Option<String>,
        /// Last day an acceptance covers, YYYY-MM-DD (required for accepted).
        #[arg(long, requires = "status")]
        until: Option<NaiveDate>,
        #[arg(long, default_value = "univm.db")]
        db: PathBuf,
    },
    /// Show which stored findings affect the assets in an inventory.
    Assets {
        #[arg(long, default_value = "univm.db")]
        db: PathBuf,
        #[arg(long, default_value = "inventory.toml")]
        inventory: PathBuf,
        /// Also count low-priority findings below High severity.
        #[arg(long)]
        all: bool,
        /// Include findings you have handled (see `univm triage`).
        #[arg(long)]
        show_handled: bool,
        /// Findings listed per asset.
        #[arg(long, default_value_t = 5)]
        per_asset: usize,
        /// Print JSON (all matches) instead of a report.
        #[arg(long)]
        json: bool,
    },
    /// Show stored findings (one per vulnerability, merged across sources).
    List {
        #[arg(long, default_value = "univm.db")]
        db: PathBuf,
        /// Include findings below High severity that aren't known-exploited.
        #[arg(long)]
        all: bool,
        /// Include findings you have handled (see `univm triage`).
        #[arg(long)]
        show_handled: bool,
        #[command(flatten)]
        output: OutputOpts,
    },
    /// Fetch and print actionable advisories without storing anything.
    Fetch {
        #[command(flatten)]
        fetch: FetchOpts,
        #[command(flatten)]
        output: OutputOpts,
    },
    /// Write the dashboard data (findings.json) and RSS feed (feed.xml).
    Export {
        #[arg(long, default_value = "univm.db")]
        db: PathBuf,
        /// Output directory (e.g. the folder GitHub Pages serves).
        #[arg(long, default_value = "site")]
        out: PathBuf,
        /// Public URL of the site, used for links in the RSS feed.
        #[arg(long, default_value = "https://adhithyas-creator.github.io/UniVM/")]
        site_url: String,
        /// Asset inventory (TOML) to include in the dashboard.
        #[arg(long)]
        inventory: Option<PathBuf>,
    },
    /// List affected product names in the database (useful when writing an
    /// inventory file).
    Products {
        #[arg(long, default_value = "univm.db")]
        db: PathBuf,
        /// Only this vendor (case-insensitive).
        #[arg(long)]
        vendor: Option<String>,
        /// Only names containing this text (case-insensitive).
        #[arg(long)]
        search: Option<String>,
    },
    /// List the available sources.
    Sources,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "univm=info".into()),
        )
        .with_writer(std::io::stderr)
        // Colour codes only on a terminal, so CI logs and grep stay clean.
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .init();

    match Cli::parse().command {
        Command::Sources => {
            for s in sources::all(30) {
                println!("{}", s.name());
            }
        }

        Command::Fetch { fetch, output } => {
            let mut advisories = fetch_all(&http_client()?, &fetch).await?;
            advisories.retain(|a| a.is_actionable());
            if let Some(v) = &output.vendor {
                advisories.retain(|a| a.vendor.eq_ignore_ascii_case(v));
            }
            advisories.sort_by_key(|a| std::cmp::Reverse(a.published));
            advisories.truncate(output.limit);
            if output.json {
                println!("{}", serde_json::to_string_pretty(&advisories)?);
            } else {
                for a in &advisories {
                    let date = a.published.map(|d| d.to_string()).unwrap_or_default();
                    let sev = a
                        .severity
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "-".into());
                    let kev = if a.known_exploited { "EXPLOITED" } else { "" };
                    println!(
                        "{date}  {:<36} {:<8} {:<9} {} {}",
                        a.id, sev, kev, a.vendor, a.product
                    );
                }
            }
        }

        Command::Update {
            db,
            fetch,
            output,
            no_enrich,
            max_lookups,
            report_dir,
            email,
            inventory,
            assets_only,
            show_handled,
        } => {
            let inventory = inventory.map(Inventory::load).transpose()?;
            let mut store = Store::open(&db)?;
            let first_run = store.count()? == 0;
            let known_sources = store.sources()?;

            let client = http_client()?;
            let advisories = fetch_all(&client, &fetch).await?;
            let now = Utc::now();
            let today = now.date_naive();
            let decisions = store.triage()?;
            // Taken before the baseline below, so an accepted finding alerts
            // even if the news that reopens it comes from a new source.
            let start = if decisions.is_empty() {
                Vec::new()
            } else {
                findings::merge(store.all()?, &store.enrichment()?)
            };
            let watched = Watched::new(&decisions, &start, today);

            // A source seen for the first time (newly added to UniVM) brings
            // its whole backlog. Record that as a baseline before taking the
            // "before" snapshot, so it isn't reported as new.
            let (baseline, regular): (Vec<Advisory>, Vec<Advisory>) = advisories
                .into_iter()
                .partition(|a| !first_run && !known_sources.contains(&a.source));
            let mut stats = store.upsert(&baseline, now)?;
            if !baseline.is_empty() {
                let new_sources: std::collections::BTreeSet<&str> =
                    baseline.iter().map(|a| a.source.as_str()).collect();
                eprintln!(
                    "new source(s) {}: {} records recorded as baseline, not reported",
                    new_sources.into_iter().collect::<Vec<_>>().join(", "),
                    baseline.len()
                );
            }
            let mut before = findings::merge(store.all()?, &store.enrichment()?);
            let rest = store.upsert(&regular, now)?;
            stats.inserted += rest.inserted;
            stats.updated += rest.updated;
            stats.unchanged += rest.unchanged;
            if !no_enrich {
                enrich_store(&mut store, &client, now, max_lookups).await?;
            }
            let after = findings::merge(store.all()?, &store.enrichment()?);
            watched.restore(&mut before, &after);

            let mut changed = findings::changes(&before, &after);
            if let Some(v) = &output.vendor {
                changed.retain(|(_, f)| f.has_vendor(v));
            }
            let matches = inventory
                .as_ref()
                .map(|inv| assets::match_findings(inv, &after));
            let asset_map = matches.as_deref().map(assets::by_finding);
            if assets_only && let Some(map) = &asset_map {
                changed.retain(|(_, f)| map.contains_key(&f.key));
            }
            // Only open findings alert. The digest is built from these, never
            // from `changed`, because it can become a public issue.
            let alerts = triage::alerts(&changed, &decisions, today);
            let hidden = changed.len() - alerts.len();

            eprintln!(
                "records: {} new, {} updated, {} unchanged | findings: {} total, {} need attention",
                stats.inserted,
                stats.updated,
                stats.unchanged,
                after.len(),
                alerts.len()
            );
            if hidden > 0 && !show_handled {
                eprintln!("{hidden} handled finding(s) hidden; add --show-handled to see them");
            }
            for reminder in triage::reminders(&decisions, &after, today) {
                eprintln!("{reminder}");
            }
            if first_run && !output.json {
                eprintln!("first run: everything counts as new; showing the most urgent");
            }

            // The first run only records a baseline: reporting thousands of
            // "new" findings at once would bury anything useful.
            if !first_run && !alerts.is_empty() && (report_dir.is_some() || email) {
                let digest = Digest {
                    date: now.date_naive(),
                    changes: &alerts,
                    total_findings: after.len(),
                    assets: asset_map.as_ref(),
                };
                if let Some(dir) = &report_dir {
                    std::fs::create_dir_all(dir)?;
                    std::fs::write(dir.join("title.txt"), digest.title())?;
                    std::fs::write(dir.join("body.md"), digest.markdown())?;
                    eprintln!("digest written to {}", dir.display());
                }
                if email {
                    match EmailConfig::from_env()? {
                        None => {
                            tracing::info!("email not configured (UNIVM_SMTP_HOST unset), skipping")
                        }
                        Some(cfg) => match email::send(&cfg, &digest.title(), &digest.plain_text())
                            .await
                        {
                            Ok(()) => tracing::info!(recipients = cfg.to.len(), "digest emailed"),
                            // Don't fail the run: the database is already
                            // updated and other channels may still deliver.
                            Err(e) => tracing::error!(error = %format!("{e:#}"), "email failed"),
                        },
                    }
                }
            } else if first_run && (report_dir.is_some() || email) {
                eprintln!("baseline run: no digest sent");
            }

            let shown = if show_handled { &changed } else { &alerts };
            let handled =
                |f: &Finding| show_handled.then(|| triage::status_of(&decisions, f, today));
            if output.json {
                let rows: Vec<_> = shown
                    .iter()
                    .take(output.limit)
                    .map(|(k, f)| {
                        let mut row = serde_json::json!({"change": k, "finding": f});
                        if let Some(s) = handled(f) {
                            row["triage"] = s.as_str().into();
                        }
                        row
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                print_changes(shown, output.limit, asset_map.as_ref(), handled);
            }
        }

        Command::Triage {
            cve,
            status,
            reason,
            until,
            db,
        } => {
            let mut store = Store::open(&db)?;
            let all = findings::merge(store.all()?, &store.enrichment()?);
            let f = all
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case(cve.trim()))
                .with_context(|| {
                    format!(
                        "{cve} is not in {}; check the ID, or run `univm update` first",
                        db.display()
                    )
                })?;
            let now = Utc::now();
            match status {
                None => {}
                Some(Status::Open) => {
                    if reason.is_some() || until.is_some() {
                        bail!("open clears the decision, so it takes no --reason or --until");
                    }
                    store.clear_triage(&f.key)?;
                }
                Some(s) => {
                    let d = Decision::new(s, reason.as_deref(), until, Risk::of(f), now)?;
                    store.set_triage(&f.key, &d)?;
                }
            }
            print_finding("", f, None);
            let decisions = store.triage()?;
            println!(
                "{}",
                triage::describe(decisions.get(&f.key), Risk::of(f), now.date_naive())
            );
        }

        Command::Export {
            db,
            out,
            site_url,
            inventory,
        } => {
            let store = Store::open(&db)?;
            let all = findings::merge(store.all()?, &store.enrichment()?);
            let names: Vec<&'static str> = sources::all(30).iter().map(|s| s.name()).collect();
            let now = Utc::now();
            std::fs::create_dir_all(&out)?;
            let inventory = inventory.map(Inventory::load).transpose()?;
            let matches = inventory
                .as_ref()
                .map(|inv| assets::match_findings(inv, &all))
                .unwrap_or_default();
            let pulse = univm::export::pulse(&all, names.len(), now);
            std::fs::write(out.join("pulse.json"), serde_json::to_string(&pulse)?)?;
            let data = univm::export::site_data(
                &all,
                names,
                inventory.as_ref().map(|inv| (inv, matches.as_slice())),
                now,
            );
            std::fs::write(out.join("findings.json"), serde_json::to_string(&data)?)?;
            std::fs::write(
                out.join("feed.xml"),
                univm::export::rss(&all, &site_url, now),
            )?;
            eprintln!(
                "exported {} findings ({} actionable) to {}",
                data.total,
                data.actionable,
                out.display()
            );
        }

        Command::Assets {
            db,
            inventory,
            all,
            show_handled,
            per_asset,
            json,
        } => {
            let inv = Inventory::load(&inventory)?;
            let store = Store::open(&db)?;
            let decisions = store.triage()?;
            let today = Utc::now().date_naive();
            let findings_all = findings::merge(store.all()?, &store.enrichment()?);
            let by_key: std::collections::HashMap<&str, &Finding> =
                findings_all.iter().map(|f| (f.key.as_str(), f)).collect();
            let matches = assets::match_findings(&inv, &findings_all);
            let mut rows: Vec<AssetRow> = matches
                .iter()
                .map(|m| {
                    let finding = by_key[m.finding.as_str()];
                    AssetRow {
                        matched: m,
                        triage: triage::status_of(&decisions, finding, today).as_str(),
                        finding,
                    }
                })
                // A finding likely to be exploited can be urgent on an asset
                // even below High severity.
                .filter(|r| {
                    json || all || r.finding.is_actionable() || r.matched.level > Level::Monitor
                })
                .collect();
            if !show_handled {
                let open = Status::Open.as_str();
                let hidden: std::collections::BTreeSet<&str> = rows
                    .iter()
                    .filter(|r| r.triage != open)
                    .map(|r| r.finding.key.as_str())
                    .collect();
                if !hidden.is_empty() {
                    eprintln!(
                        "{} handled finding(s) hidden; add --show-handled to see them",
                        hidden.len()
                    );
                }
                rows.retain(|r| r.triage == open);
            }
            if json {
                if show_handled {
                    println!("{}", serde_json::to_string_pretty(&rows)?);
                } else {
                    let matches: Vec<_> = rows.iter().map(|r| r.matched).collect();
                    println!("{}", serde_json::to_string_pretty(&matches)?);
                }
                return Ok(());
            }
            if !inv.organisation.name.is_empty() {
                println!("{}\n", inv.organisation.name);
            }
            for asset in &inv.assets {
                let mine: Vec<&AssetRow> = rows
                    .iter()
                    .filter(|r| r.matched.asset == asset.name)
                    .collect();
                let levels: Vec<String> = Level::ALL
                    .into_iter()
                    .filter_map(|level| {
                        let n = mine.iter().filter(|r| r.matched.level == level).count();
                        (n > 0).then(|| format!("{n} {level}"))
                    })
                    .collect();
                println!(
                    "{}  [{} {}{}]  {} finding(s){}{}",
                    asset.name,
                    asset.vendor,
                    asset.product,
                    asset
                        .version
                        .as_deref()
                        .map(|v| format!(" {v}"))
                        .unwrap_or_default(),
                    mine.len(),
                    if levels.is_empty() { "" } else { ": " },
                    levels.join(", ")
                );
                for r in mine.iter().take(per_asset) {
                    let sev = r
                        .finding
                        .severity
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "-".into());
                    let handled = if r.triage == Status::Open.as_str() {
                        String::new()
                    } else {
                        format!(" ({})", r.triage)
                    };
                    println!(
                        "    {:<10} {:<16} {:<8} {}{handled}",
                        r.matched.level, r.finding.key, sev, r.matched.reason
                    );
                }
                if mine.len() > per_asset {
                    println!("    ... and {} more", mine.len() - per_asset);
                }
            }
        }

        Command::Products { db, vendor, search } => {
            let store = Store::open(&db)?;
            let mut counts: std::collections::BTreeMap<(String, String), usize> =
                Default::default();
            for f in findings::merge(store.all()?, &store.enrichment()?) {
                if vendor.as_deref().is_some_and(|v| !f.has_vendor(v)) {
                    continue;
                }
                for p in &f.affected_products {
                    if search
                        .as_deref()
                        .is_some_and(|q| !p.to_lowercase().contains(&q.to_lowercase()))
                    {
                        continue;
                    }
                    *counts.entry((f.vendors.join(", "), p.clone())).or_default() += 1;
                }
            }
            for ((v, p), n) in counts {
                println!("{n:>5}  {v} | {p}");
            }
        }

        Command::List {
            db,
            all,
            show_handled,
            output,
        } => {
            let store = Store::open(&db)?;
            let decisions = store.triage()?;
            let today = Utc::now().date_naive();
            let mut list = findings::merge(store.all()?, &store.enrichment()?);
            if !all {
                list.retain(Finding::is_actionable);
            }
            if let Some(v) = &output.vendor {
                list.retain(|f| f.has_vendor(v));
            }
            if !show_handled {
                let total = list.len();
                list.retain(|f| triage::status_of(&decisions, f, today) == Status::Open);
                if list.len() < total {
                    eprintln!(
                        "{} handled finding(s) hidden; add --show-handled to see them",
                        total - list.len()
                    );
                }
            }
            list.truncate(output.limit);
            let handled =
                |f: &Finding| show_handled.then(|| triage::status_of(&decisions, f, today));
            if output.json {
                let rows: Vec<_> = list
                    .iter()
                    .map(|f| ListRow {
                        finding: f,
                        triage: handled(f).map(Status::as_str),
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                for f in &list {
                    print_finding("", f, handled(f));
                }
            }
        }
    }
    Ok(())
}

/// One row of `univm list --json`: the finding, plus its status on request.
#[derive(serde::Serialize)]
struct ListRow<'a> {
    #[serde(flatten)]
    finding: &'a Finding,
    #[serde(skip_serializing_if = "Option::is_none")]
    triage: Option<&'static str>,
}

/// One finding on one asset, for `univm assets`.
#[derive(serde::Serialize)]
struct AssetRow<'a> {
    #[serde(flatten)]
    matched: &'a assets::Match,
    triage: &'static str,
    #[serde(skip)]
    finding: &'a Finding,
}

fn http_client() -> Result<reqwest::Client> {
    univm::http::client()
}

/// Fetch every selected source. A failing source is logged and skipped.
async fn fetch_all(client: &reqwest::Client, opts: &FetchOpts) -> Result<Vec<Advisory>> {
    let mut advisories = Vec::new();
    for s in sources::all(opts.days) {
        if opts
            .source
            .as_deref()
            .is_some_and(|wanted| wanted != s.name())
        {
            continue;
        }
        match s.fetch(client).await {
            Ok(mut found) => {
                tracing::info!(source = s.name(), count = found.len(), "fetched");
                advisories.append(&mut found);
            }
            Err(e) => tracing::error!(source = s.name(), error = %format!("{e:#}"), "fetch failed"),
        }
    }
    Ok(advisories)
}

/// How long a "no score in the CVE record" result is trusted before checking
/// again (CNAs and CISA often add scores days after publication).
const RECHECK_SCORE_AFTER_DAYS: i64 = 3;
/// EPSS is recalculated daily.
const REFRESH_EPSS_AFTER_HOURS: i64 = 20;

/// Fill in missing CVSS scores and refresh EPSS, caching the results.
async fn enrich_store(
    store: &mut Store,
    client: &reqwest::Client,
    now: DateTime<Utc>,
    max_lookups: usize,
) -> Result<()> {
    let cached = store.enrichment()?;
    let current = findings::merge(store.all()?, &cached);
    let stale =
        |checked: Option<DateTime<Utc>>, max_age: Age| checked.is_none_or(|t| now - t > max_age);

    let need_score: Vec<String> = current
        .iter()
        .filter(|f| f.cvss_score.is_none() && enrich::is_cve_id(&f.key))
        .filter(|f| {
            stale(
                cached.get(&f.key).and_then(|e| e.cvss_checked),
                Age::days(RECHECK_SCORE_AFTER_DAYS),
            )
        })
        .map(|f| f.key.clone())
        .take(max_lookups)
        .collect();
    if !need_score.is_empty() {
        let scores = enrich::fetch_scores(client, &need_score).await;
        let found = scores.iter().filter(|(_, s)| s.is_some()).count();
        tracing::info!(
            looked_up = need_score.len(),
            scored = found,
            "CVE record scores"
        );
        store.set_scores(&scores, now)?;
    }

    let need_epss: Vec<String> = current
        .iter()
        .filter(|f| enrich::is_cve_id(&f.key))
        .filter(|f| {
            stale(
                cached.get(&f.key).and_then(|e| e.epss_checked),
                Age::hours(REFRESH_EPSS_AFTER_HOURS),
            )
        })
        .map(|f| f.key.clone())
        .collect();
    if !need_epss.is_empty() {
        let rows = enrich::fetch_epss(client, &need_epss).await;
        tracing::info!(
            requested = need_epss.len(),
            received = rows.len(),
            "EPSS scores"
        );
        store.set_epss(&rows, now)?;
    }
    Ok(())
}

fn print_changes(
    changed: &[(ChangeKind, &Finding)],
    limit: usize,
    on_assets: Option<&BTreeMap<String, Vec<&assets::Match>>>,
    handled: impl Fn(&Finding) -> Option<Status>,
) {
    for (kind, f) in changed.iter().take(limit) {
        let label = match kind {
            ChangeKind::New => "NEW",
            ChangeKind::NowExploited => "NOW EXPLOITED",
            ChangeKind::SeverityRaised => "SEVERITY UP",
        };
        print_finding(label, f, handled(f));
        for m in on_assets.and_then(|a| a.get(&f.key)).into_iter().flatten() {
            println!("{:14}{}: {} ({})", "", m.asset, m.level, m.reason);
        }
    }
    if changed.len() > limit {
        println!(
            "... and {} more (use --limit or `univm list`)",
            changed.len() - limit
        );
    }
}

/// `status` is only shown when it says something: open is the normal case.
fn print_finding(label: &str, f: &Finding, status: Option<Status>) {
    let date = f.published.map(|d| d.to_string()).unwrap_or_default();
    let sev = f
        .severity
        .map(|s| s.to_string())
        .unwrap_or_else(|| "-".into());
    let kev = if f.known_exploited { "EXPLOITED" } else { "" };
    let epss = f
        .epss
        .map(|e| format!("{:.1}%", e * 100.0))
        .unwrap_or_else(|| "-".into());
    let product: String = f.product.chars().take(60).collect();
    let status = status
        .filter(|s| *s != Status::Open)
        .map(|s| format!(" ({s})"))
        .unwrap_or_default();
    println!(
        "{label:<14}{date}  {:<16} {:<8} {:<9} EPSS {:>6}  {} | {} [{}]{status}",
        f.key,
        sev,
        kev,
        epss,
        f.vendors.join(", "),
        product,
        f.sources.join("+")
    );
}
