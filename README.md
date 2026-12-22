# git-backport

A command-line tool for backporting commits or patches from one git branch to another, with support for Jira ticket tracking and patch state management.

## Description

`git-backport` simplifies the process of backporting commits or patches from an upstream branch (e.g., `main`) to your current branch. It automatically:

- Fetches commits or patches from a remote repository
- Validates that commits exist in the specified reference
- Creates properly formatted patch files with Jira ticket information
- Applies patches sequentially using `git am`
- Tracks pending patches for resuming interrupted backports

## Features

- **Commit Backporting**: Backport commits by their hash from a remote branch
- **Patch Backporting**: Backport patches from URLs or message IDs (e.g., from mailing lists)
- **Jira Integration**: Automatically includes Jira ticket URLs in patch headers
- **CVE Tracking**: Records CVE identifiers in patch headers
- **State Management**: Tracks pending patches, allowing you to resume interrupted backports
- **Git Worktree Support**: Works correctly with git worktrees
- **Validation**: Verifies commits exist in the specified reference before backporting

## Installation

### Prerequisites

- Rust 1.70 or later
- Git 2.0 or later

### Build from Source

```bash
git clone <repository-url>
cd git-backport
cargo build --release
```

The binary will be available at `target/release/git-backport`.

## How It Works

1. **Validation**: Verifies that all commits exist in the specified reference
2. **Patch Creation**: Generates patch files with proper headers including:
   - Original commit information
   - Jira ticket URL
   - CVE identifiers, if any
   - Upstream status (remote URL and reference)
   - Signed-off-by line
3. **State Tracking**: Saves patch queue to `.git/git-backport/state.json`
4. **Application**: Applies patches sequentially using `git am -3`
5. **Cleanup**: Removes patch files and state after successful completion

## Directory Structure

The tool creates the following structure in your git repository:

```
.git/
└── git-backport/
    ├── patches/          # Temporary patch files
    └── state.json       # Pending patch state
```

## Examples

### Backport a Single Commit

```bash
# Backport commit abc123 from main branch
git-backport commit \
  --jira https://jira.example.com/browse/PROJ-123 \
  abc123def4567890123456789012345678901234
```

### Backport Multiple Commits

```bash
# Backport multiple commits in order
git-backport commit \
  --remote upstream \
  --ref main \
  --jira https://jira.example.com/browse/PROJ-123 \
  abc123 \
  def456 \
  ghi789
```

### Backport a Commit Fixing a CVE

```bash
# Backport commit abc123 and record the CVE it fixes (--cve can be repeated)
git-backport commit \
  --jira https://jira.example.com/browse/PROJ-123 \
  --cve CVE-2024-56625 \
  abc123def4567890123456789012345678901234
```

### Backport from a Patch URL

```bash
# Backport from a mailing list patch
git-backport patch \
  --jira https://jira.example.com/browse/PROJ-123 \
  https://lore.kernel.org/r/20240101120000.123456-1-author@example.com
```

### Resume Interrupted Backport

```bash
# If a backport was interrupted, resume it
git-backport pending resume
```

## Logging

The tool uses structured logging. Set the `RUST_LOG` environment variable to control verbosity:

```bash
# Show debug information
RUST_LOG=debug git-backport commit --jira https://... abc123

# Show only errors
RUST_LOG=error git-backport commit --jira https://... abc123
```