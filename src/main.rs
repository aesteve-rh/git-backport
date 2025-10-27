use clap::Parser;
use thiserror::Error;
use tracing::{Level, info};
use tracing_subscriber::filter::EnvFilter;

#[derive(Debug, Error)]
pub(crate) enum BackportError {}

#[derive(Debug, Parser)]
#[command(about)]
#[command(version)]
struct Cli {}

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

    info!("cli = {:#?}", cli);

    Ok(())
}
