//! UniVM — Unified Vulnerability Manager.

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::time::Duration;
use univm::sources;

#[derive(Parser)]
#[command(name = "univm", version, about = "Unified Vulnerability Manager")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Fetch advisories from all sources and print the actionable ones.
    Fetch {
        /// Only fetch from this source (e.g. "cisa-kev").
        #[arg(long)]
        source: Option<String>,
        /// Only show advisories for this vendor (case-insensitive).
        #[arg(long)]
        vendor: Option<String>,
        /// Print JSON instead of a table.
        #[arg(long)]
        json: bool,
        /// Maximum number of advisories to print (newest first).
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// For vendor feeds, only download advisories updated in the last N days.
        #[arg(long, default_value_t = 30)]
        days: i64,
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

    let cli = Cli::parse();
    match cli.command {
        Command::Sources => {
            for s in sources::all(30) {
                println!("{}", s.name());
            }
        }
        Command::Fetch {
            source,
            vendor,
            json,
            limit,
            days,
        } => {
            let client = reqwest::Client::builder()
                .user_agent(concat!(
                    "univm/",
                    env!("CARGO_PKG_VERSION"),
                    " (+https://github.com/AdhithyaS-creator/UniVM)"
                ))
                .timeout(Duration::from_secs(30))
                .build()?;

            let mut advisories = Vec::new();
            for s in sources::all(days) {
                if source.as_deref().is_some_and(|wanted| wanted != s.name()) {
                    continue;
                }
                match s.fetch(&client).await {
                    Ok(mut found) => {
                        tracing::info!(source = s.name(), count = found.len(), "fetched");
                        advisories.append(&mut found);
                    }
                    // One broken source must not stop the others.
                    Err(e) => {
                        tracing::error!(source = s.name(), error = %format!("{e:#}"), "fetch failed")
                    }
                }
            }

            advisories.retain(|a| a.is_actionable());
            if let Some(v) = &vendor {
                advisories.retain(|a| a.vendor.eq_ignore_ascii_case(v));
            }
            advisories.sort_by_key(|a| std::cmp::Reverse(a.published));
            advisories.truncate(limit);

            if json {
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
                        "{date}  {:<16} {:<8} {:<9} {} {}",
                        a.id, sev, kev, a.vendor, a.product
                    );
                }
            }
        }
    }
    Ok(())
}
