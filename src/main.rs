use clap::{Parser, Subcommand};
use thiserror::Error;
use tracing::{Level, error, info};
use tracing_subscriber::filter::EnvFilter;
use url::Url;

mod git;
use git::{Hash, is_commit_in_ref, resolve_remote_url};

#[derive(Debug, Error)]
pub(crate) enum BackportError {}

#[derive(Debug, Parser)]
#[command(about)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Backport a commit by hash
    Commit {
        /// Git remote name or URL to a git repository.
        #[arg(default_value = "origin", long = "remote")]
        remote: String,

        /// Git reference name to backport from.
        #[arg(default_value = "main", long = "ref")]
        ref_name: String,

        /// Commit hashes to backport
        #[arg(required = true)]
        hashes: Vec<Hash>,
    },
    /// Backport a patch by URL
    Patch {
        /// Patch URLs to backport
        #[arg(required = true)]
        urls: Vec<Url>,
    },
}

fn main() -> Result<(), BackportError> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::builder()
                .with_default_directive(Level::INFO.into())
                .from_env_lossy(),
        )
        .with_ansi(true)
        .without_time()
        .init();

    let cli = Cli::parse();

    match &cli.command {
        Commands::Commit {
            remote,
            ref_name,
            hashes,
        } => match resolve_remote_url(remote) {
            Ok(url) => {
                info!(
                    "Backporting {} commits from remote {} reference {}",
                    hashes.len(),
                    url.as_str(),
                    ref_name,
                );

                if !hashes
                    .iter()
                    .all(|hash| is_commit_in_ref(hash, ref_name).unwrap())
                {
                    error!("Some commits are not in the reference");
                    std::process::exit(1);
                }

                for hash in hashes {
                    info!("  - {}", hash.as_ref());
                }
            }
            Err(e) => {
                error!("{}", e);
                std::process::exit(1);
            }
        },
        Commands::Patch { urls } => {
            info!("Backporting {} patches by URL", urls.len());
            for url in urls {
                info!("  - {}", url);
            }
        }
    };

    Ok(())
}
