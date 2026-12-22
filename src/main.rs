use core::fmt;
use std::{collections::VecDeque, fs::File, path::PathBuf};

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{Level, debug, error, info};
use tracing_subscriber::filter::EnvFilter;
use url::Url;

mod cve;
mod email;
mod git;
mod rfc5322;

use cve::Cve;
use email::{Patch, PatchSource};
use git::{Hash, do_commit, is_commit_in_ref, resolve_remote_url};
use rfc5322::MessageId;

#[derive(Debug, Error)]
pub(crate) enum BackportError {
    #[error("Command failed: {0}")]
    CommandFailed(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("There are pending patches. Please run `git-backport pending resume` to resume them.")]
    PendingPatches,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
enum PatchProvenance {
    Hash(Hash),
    MessageId(MessageId),
    Url(Url),
}

impl fmt::Display for PatchProvenance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PatchProvenance::Url(url) => f.write_str(url.as_str()),
            PatchProvenance::MessageId(msgid) => f.write_str(msgid.as_ref()),
            PatchProvenance::Hash(hash) => f.write_str(hash.as_ref()),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct PatchState {
    // Provenance of the patch. Cosmetic only.
    provenance: PatchProvenance,

    // Path to the patch file.
    path: PathBuf,
}

#[derive(Debug, Deserialize, Serialize)]
struct State {
    patches: VecDeque<PatchState>,
}

impl State {
    #[must_use]
    fn new(patches: &[PatchState]) -> Self {
        let patches = patches.to_vec();

        let mut queue: VecDeque<PatchState> = VecDeque::with_capacity(patches.len());
        queue.extend(patches);

        Self { patches: queue }
    }

    fn has_pending_state() -> bool {
        let state_file = git::get_backport_state_file().unwrap();

        state_file.exists()
    }

    fn load() -> Option<Self> {
        let state_file = git::get_backport_state_file().unwrap();

        if state_file.exists() {
            let file = File::open(state_file).unwrap();
            serde_json::from_reader(file).unwrap()
        } else {
            None
        }
    }

    fn peek(&self) -> Option<&PatchState> {
        self.patches.front()
    }

    fn pop(&mut self) -> Option<PatchState> {
        self.patches.pop_front()
    }

    fn remove(self) {
        let state_file = git::get_backport_state_file().unwrap();

        std::fs::remove_file(state_file).unwrap();
    }

    fn save(&self) {
        let state_file = git::get_backport_state_file().unwrap();
        let file = File::create(state_file).unwrap();

        serde_json::to_writer_pretty(file, self).unwrap();
    }
}

fn run_state(state: &mut State) {
    while let Some(patch) = state.peek() {
        debug!("Applying patch {}", patch.path.display());

        let new_hash = do_commit(&patch.path).unwrap();

        info!(" - {} -> {}", patch.provenance, new_hash.as_ref());

        let patch = state.pop().unwrap();
        state.save();

        std::fs::remove_file(&patch.path).unwrap();
    }
}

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

        // URL to the Jira ticket
        #[arg(short, long)]
        jira: Url,

        /// CVE identifier to record in every backported commit. Can be repeated.
        #[arg(long = "cve", value_name = "CVE")]
        cves: Vec<Cve>,

        /// Commit hashes to backport
        #[arg(required = true)]
        hashes: Vec<Hash>,
    },
    /// Backport a patch by URL
    Patch {
        // URL to the Jira ticket
        #[arg(short, long)]
        jira: Url,

        /// CVE identifier to record in every backported patch. Can be repeated.
        #[arg(long = "cve", value_name = "CVE")]
        cves: Vec<Cve>,

        /// Patch URLs or message IDs to backport
        #[arg(required = true)]
        urls: Vec<Patch>,
    },
    Pending {
        #[command(subcommand)]
        command: PendingCommands,
    },
}

#[derive(Debug, Subcommand)]
enum PendingCommands {
    /// Abort pending patches
    Abort,

    /// List pending patches
    List,

    /// Resume pending patches
    Resume,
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

    let backport_dir = git::get_backport_dir().unwrap();
    if !backport_dir.exists() {
        std::fs::create_dir(&backport_dir).unwrap();
    }

    let patches_dir = git::get_backport_patches_dir().unwrap();
    if !patches_dir.exists() {
        std::fs::create_dir(&patches_dir).unwrap();
    }

    match &cli.command {
        Commands::Commit {
            remote,
            ref_name,
            jira,
            cves,
            hashes,
        } => match resolve_remote_url(remote) {
            Ok(url) => {
                if State::has_pending_state() {
                    return Err(BackportError::PendingPatches);
                }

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

                let patches = hashes
                    .iter()
                    .map(|hash| {
                        debug!("Preparing patch for commit {}", hash.as_ref());
                        PatchState {
                            provenance: PatchProvenance::Hash(hash.clone()),
                            path: git::prepare_patch(
                                &patches_dir,
                                jira,
                                cves,
                                &url,
                                ref_name,
                                hash,
                            )
                            .unwrap(),
                        }
                    })
                    .collect::<Vec<_>>();

                let mut state = State::new(&patches);
                state.save();

                run_state(&mut state);

                info!("Backported {} commits", hashes.len());

                state.remove();
            }
            Err(e) => {
                error!("{}", e);
                std::process::exit(1);
            }
        },
        Commands::Patch { jira, cves, urls } => {
            if State::has_pending_state() {
                return Err(BackportError::PendingPatches);
            }

            info!("Backporting {} patches by URL", urls.len());

            let temp_dir = tempfile::tempdir().unwrap();
            let temp_dir_path = temp_dir.keep();

            debug!("Temporary directory: {}", temp_dir_path.display());

            let patches = urls
                .iter()
                .map(|url| {
                    debug!("Fetching patch from {}", url.to_url());

                    let patch = url.clone().fetch(&temp_dir_path).unwrap();

                    PatchState {
                        provenance: match patch.source() {
                            PatchSource::Url(url) => PatchProvenance::Url(url.clone()),
                            PatchSource::MessageId(msgid) => {
                                PatchProvenance::MessageId(msgid.clone())
                            }
                        },
                        path: email::prepare_patch(&patches_dir, jira, cves, patch).unwrap(),
                    }
                })
                .collect::<Vec<_>>();

            let mut state = State::new(&patches);
            state.save();

            run_state(&mut state);

            info!("Backported {} patches", urls.len());

            state.remove();
        }
        Commands::Pending { command } => match command {
            PendingCommands::Abort => {
                info!("Aborting pending patches");
                if let Some(state) = State::load() {
                    state.remove();
                    info!("Pending patches aborted");
                } else {
                    info!("No pending patches");
                }
            }
            PendingCommands::List => {
                info!("Listing pending patches");

                if let Some(state) = State::load() {
                    info!("Pending patches: {}", state.patches.len());
                    for patch in state.patches {
                        info!("  - {} ({})", patch.provenance, patch.path.display());
                    }
                } else {
                    info!("No pending patches");
                }
            }
            PendingCommands::Resume => {
                info!("Resuming pending patches");
                if let Some(mut state) = State::load() {
                    info!("Resuming {} pending patches", state.patches.len());

                    // Remove the first patch from the queue and assume it was applied successfully
                    let _ = state.pop();

                    // Save the state again to remove the applied patch from the queue
                    state.save();

                    // Run the state again to apply the remaining patches
                    run_state(&mut state);

                    // Remove the state file now that all patches were applied successfully
                    state.remove();
                } else {
                    info!("No pending patches");
                }
            }
        },
    };

    Ok(())
}
