//! UniVM — Unified Vulnerability Manager.

use anyhow::Result;
use chrono::Utc;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::time::Duration;
use univm::findings::{self, ChangeKind, Finding};
use univm::model::Advisory;
use univm::sources;
use univm::store::Store;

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
    /// Fetch, store, and report what is new or escalated since the last run.
    Update {
        /// Database file.
        #[arg(long, default_value = "univm.db")]
        db: PathBuf,
        #[command(flatten)]
        fetch: FetchOpts,
        #[command(flatten)]
        output: OutputOpts,
    },
    /// Show stored findings (one per vulnerability, merged across sources).
    List {
        #[arg(long, default_value = "univm.db")]
        db: PathBuf,
        /// Include findings below High severity that aren't known-exploited.
        #[arg(long)]
        all: bool,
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
        .init();

    match Cli::parse().command {
        Command::Sources => {
            for s in sources::all(30) {
                println!("{}", s.name());
            }
        }

        Command::Fetch { fetch, output } => {
            let mut advisories = fetch_all(&fetch).await?;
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

        Command::Update { db, fetch, output } => {
            let mut store = Store::open(&db)?;
            let first_run = store.count()? == 0;
            let before = findings::merge(store.all()?);

            let advisories = fetch_all(&fetch).await?;
            let stats = store.upsert(&advisories, Utc::now())?;
            let after = findings::merge(store.all()?);

            let mut changed = findings::changes(&before, &after);
            if let Some(v) = &output.vendor {
                changed.retain(|(_, f)| f.vendor.eq_ignore_ascii_case(v));
            }

            eprintln!(
                "records: {} new, {} updated, {} unchanged | findings: {} total, {} need attention",
                stats.inserted,
                stats.updated,
                stats.unchanged,
                after.len(),
                changed.len()
            );
            if first_run && !output.json {
                eprintln!("first run: everything counts as new; showing the most urgent");
            }

            if output.json {
                let rows: Vec<_> = changed
                    .iter()
                    .take(output.limit)
                    .map(|(k, f)| serde_json::json!({"change": k, "finding": f}))
                    .collect();
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                print_changes(&changed, output.limit);
            }
        }

        Command::List { db, all, output } => {
            let store = Store::open(&db)?;
            let mut list = findings::merge(store.all()?);
            if !all {
                list.retain(Finding::is_actionable);
            }
            if let Some(v) = &output.vendor {
                list.retain(|f| f.vendor.eq_ignore_ascii_case(v));
            }
            list.truncate(output.limit);
            if output.json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                for f in &list {
                    print_finding("", f);
                }
            }
        }
    }
    Ok(())
}

/// Fetch every selected source. A failing source is logged and skipped.
async fn fetch_all(opts: &FetchOpts) -> Result<Vec<Advisory>> {
    let client = reqwest::Client::builder()
        .user_agent(concat!(
            "univm/",
            env!("CARGO_PKG_VERSION"),
            " (+https://github.com/AdhithyaS-creator/UniVM)"
        ))
        .timeout(Duration::from_secs(30))
        .build()?;

    let mut advisories = Vec::new();
    for s in sources::all(opts.days) {
        if opts
            .source
            .as_deref()
            .is_some_and(|wanted| wanted != s.name())
        {
            continue;
        }
        match s.fetch(&client).await {
            Ok(mut found) => {
                tracing::info!(source = s.name(), count = found.len(), "fetched");
                advisories.append(&mut found);
            }
            Err(e) => tracing::error!(source = s.name(), error = %format!("{e:#}"), "fetch failed"),
        }
    }
    Ok(advisories)
}

fn print_changes(changed: &[(ChangeKind, &Finding)], limit: usize) {
    for (kind, f) in changed.iter().take(limit) {
        let label = match kind {
            ChangeKind::New => "NEW",
            ChangeKind::NowExploited => "NOW EXPLOITED",
            ChangeKind::SeverityRaised => "SEVERITY UP",
        };
        print_finding(label, f);
    }
    if changed.len() > limit {
        println!(
            "... and {} more (use --limit or `univm list`)",
            changed.len() - limit
        );
    }
}

fn print_finding(label: &str, f: &Finding) {
    let date = f.published.map(|d| d.to_string()).unwrap_or_default();
    let sev = f
        .severity
        .map(|s| s.to_string())
        .unwrap_or_else(|| "-".into());
    let kev = if f.known_exploited { "EXPLOITED" } else { "" };
    let product: String = f.product.chars().take(60).collect();
    println!(
        "{label:<14}{date}  {:<16} {:<8} {:<9} {} | {} [{}]",
        f.key,
        sev,
        kev,
        f.vendor,
        product,
        f.sources.join("+")
    );
}
