use std::{
    env::current_dir,
    fs::File,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    str::FromStr,
};

use git_url_parse::GitUrl;
use jiff::{Zoned, fmt::rfc2822};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::debug;
use url::Url;

use crate::cve::{self, Cve};

/// Error type for parsing hash, CVE or URL
#[derive(Debug, Error, Clone)]
pub(crate) enum ParseError {
    #[error("Input is empty")]
    Empty,

    #[error("Malformed input: '{0}'")]
    MalformedInput(String),
}

/// Represents a SHA1 hash
#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Hash, Serialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct Hash(String);

impl TryFrom<&str> for Hash {
    type Error = ParseError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::from_str(value)
    }
}

impl TryFrom<String> for Hash {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::from_str(&value)
    }
}

impl From<Hash> for String {
    fn from(hash: Hash) -> Self {
        hash.0
    }
}

impl FromStr for Hash {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err(ParseError::Empty);
        }

        // Check if it's a valid SHA1 hash (including shortened git-style hashes)
        // A valid SHA1 hash is 7-40 hex characters
        if s.len() >= 7 && s.len() <= 40 && s.chars().all(|c| c.is_ascii_hexdigit()) {
            return Ok(Self(s.to_string()));
        }

        Err(ParseError::MalformedInput(s.to_string()))
    }
}

impl AsRef<str> for Hash {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod hash_tests {
    use rstest::rstest;
    use test_log::test;

    use super::*;

    #[test]
    #[rstest]
    fn test_full_sha1_hash() {
        // Test full SHA1 hash (40 hex characters)
        let hash = "0123456789abcdef0123456789abcdef01234567";
        let result = Hash::from_str(hash);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().as_ref(), hash);
    }

    #[test]
    #[rstest]
    fn test_full_sha1_hash_uppercase() {
        // Test full SHA1 hash with uppercase letters
        let hash = "0123456789ABCDEF0123456789ABCDEF01234567";
        let result = Hash::from_str(hash);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().as_ref(), hash);
    }

    #[test]
    #[rstest]
    fn test_short_sha1_hash_8_chars() {
        // Test short git-style hash (8 characters)
        let hash = "01234567";
        let result = Hash::from_str(hash);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().as_ref(), hash);
    }

    #[test]
    #[rstest]
    fn test_short_sha1_hash_12_chars() {
        // Test short git-style hash (12 characters)
        let hash = "0123456789ab";
        let result = Hash::from_str(hash);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().as_ref(), hash);
    }

    #[test]
    #[rstest]
    fn test_short_sha1_hash_7_chars() {
        // Test minimum git short hash (7 characters)
        let hash = "0123456";
        let result = Hash::from_str(hash);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().as_ref(), hash);
    }

    #[test]
    #[rstest]
    fn test_empty_string() {
        // Test empty string (should be invalid)
        let result = Hash::from_str("");
        assert!(result.is_err());
        match result.unwrap_err() {
            ParseError::Empty => (),
            _ => panic!("Expected Empty variant"),
        }
    }

    #[test]
    #[rstest]
    fn test_too_short_string() {
        // Test string that's too short to be a valid hash
        let too_short = "abc";
        let result = Hash::from_str(too_short);
        assert!(result.is_err());
        match result.unwrap_err() {
            ParseError::MalformedInput(input) => {
                assert_eq!(input, too_short);
            }
            _ => panic!("Expected MalformedInput variant"),
        }
    }

    #[test]
    #[rstest]
    fn test_invalid_hex_characters() {
        // Test string with invalid hex characters
        let invalid = "0123456789abcdef0123456789abcdef0123456g"; // contains 'g'
        let result = Hash::from_str(invalid);
        assert!(result.is_err());
        match result.unwrap_err() {
            ParseError::MalformedInput(input) => {
                assert_eq!(input, invalid);
            }
            _ => panic!("Expected MalformedInput variant"),
        }
    }

    #[test]
    #[rstest]
    fn test_invalid_hash_too_long() {
        // Test hash that's longer than 40 characters
        let too_long = "0123456789abcdef0123456789abcdef01234567extra";
        let result = Hash::from_str(too_long);
        assert!(result.is_err());
        match result.unwrap_err() {
            ParseError::MalformedInput(input) => {
                assert_eq!(input, too_long);
            }
            _ => panic!("Expected MalformedInput variant"),
        }
    }

    #[test]
    #[rstest]
    fn test_hash_with_special_characters() {
        // Test hash-like string with special characters
        let with_special_characters = "01234567-89ab";
        let result = Hash::from_str(with_special_characters);
        assert!(result.is_err());
        match result.unwrap_err() {
            ParseError::MalformedInput(input) => {
                assert_eq!(input, with_special_characters);
            }
            _ => panic!("Expected MalformedInput variant"),
        }
    }
}

/// Error type for git operations
#[derive(Debug, Error)]
pub(crate) enum GitError {
    #[error("Failed to execute git command: {0}")]
    CommandFailed(String),

    #[error("Commit '{0}' not found")]
    CommitNotFound(String),

    #[error("Ref '{0}' not found")]
    RefNotFound(String),

    #[error("Remote '{0}' not found")]
    RemoteNotFound(String),

    #[error("Invalid remote URL: {0}")]
    InvalidUrl(String),
}

/// Internal function that returns the path to the .git directory using `git rev-parse --git-dir`.
///
/// `work_dir` is the working directory for the git command.
fn get_git_dir_in_dir(work_dir: &Path) -> Result<PathBuf, GitError> {
    let output = Command::new("git")
        .current_dir(work_dir)
        .args(["rev-parse", "--git-dir"])
        .output()
        .map_err(|e| {
            GitError::CommandFailed(format!("Failed to execute git rev-parse --git-dir: {}", e))
        })?;

    debug!("git rev-parse --git-dir output: {:?}", output);

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(GitError::CommandFailed(format!(
            "git rev-parse --git-dir failed: Exit code: {:?}, Error: {}",
            output.status.code(),
            stderr
        )));
    }

    let git_dir_str = String::from_utf8(output.stdout)
        .map_err(|e| GitError::CommandFailed(format!("Invalid UTF-8 in git output: {}", e)))?;

    // Convert the string to a PathBuf
    // If it's a relative path, resolve it relative to the work_dir
    let git_dir_path = PathBuf::from(git_dir_str.trim());
    if git_dir_path.is_absolute() {
        Ok(git_dir_path)
    } else {
        Ok(work_dir.join(git_dir_path))
    }
}

/// Returns the path to the .git directory using `git rev-parse --git-dir`.
pub(crate) fn get_git_dir() -> Result<PathBuf, GitError> {
    get_git_dir_in_dir(&current_dir().unwrap())
}

#[cfg(test)]
mod get_git_dir_tests {
    use rstest::rstest;
    use tempfile::TempDir;

    use super::*;
    use crate::git::test_helpers::{git_repo, git_repo_with_commits};

    #[rstest]
    fn test_get_git_dir(git_repo: TempDir) {
        // Test that we can get the .git directory path
        let repo_path = git_repo.path();
        let result = get_git_dir_in_dir(repo_path);
        assert!(result.is_ok());

        let git_dir = result.unwrap();
        assert!(git_dir.exists(), "Git directory should exist");
        assert!(git_dir.is_dir(), "Git directory should be a directory");
        assert_eq!(git_dir, repo_path.join(".git"));
    }

    #[rstest]
    fn test_get_git_dir_absolute_path(git_repo: TempDir) {
        // Test that the returned path is absolute
        let repo_path = git_repo.path();
        let result = get_git_dir_in_dir(repo_path);
        assert!(result.is_ok());

        let git_dir = result.unwrap();
        assert!(
            git_dir.is_absolute(),
            "Git directory path should be absolute"
        );
    }

    #[rstest]
    fn test_get_git_dir_in_subdirectory(git_repo: TempDir) {
        // Test that we can get the .git directory from a subdirectory
        let repo_path = git_repo.path();

        // Create a subdirectory
        let subdir = repo_path.join("subdir");
        std::fs::create_dir_all(&subdir).expect("Failed to create subdirectory");

        // Get git dir from subdirectory should still return the repo's .git directory
        let result = get_git_dir_in_dir(&subdir);
        assert!(result.is_ok());

        let git_dir = result.unwrap();
        assert_eq!(git_dir, repo_path.join(".git"));
    }

    #[rstest]
    fn test_get_git_dir_nonexistent_directory() {
        // Test that getting git dir from a non-git directory fails
        let temp_dir = TempDir::new().expect("Failed to create temp directory");
        let non_git_dir = temp_dir.path().join("not-a-git-repo");
        std::fs::create_dir_all(&non_git_dir).expect("Failed to create directory");

        let result = get_git_dir_in_dir(&non_git_dir);
        assert!(result.is_err());
        match result.unwrap_err() {
            GitError::CommandFailed(_) => {}
            _ => panic!("Expected CommandFailed error"),
        }
    }

    #[rstest]
    fn test_get_git_dir_in_worktree(git_repo_with_commits: (TempDir, String, String)) {
        // Test that we can get the .git directory from a worktree
        let (git_repo, _, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        // Create a new branch for the worktree (worktrees can't use the same branch)
        let output =
            test_helpers::run_git_command(&["branch", "worktree-branch", "main"], repo_path)
                .expect("Failed to create branch");
        if !output.status.success() {
            panic!(
                "Failed to create branch: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let worktree_tmp_dir = TempDir::new().expect("Failed to create temp directory");
        let worktree_path = worktree_tmp_dir.path();

        // Create a worktree (worktrees require at least one commit)
        let output = test_helpers::run_git_command(
            &[
                "worktree",
                "add",
                worktree_path.to_str().unwrap(),
                "worktree-branch",
            ],
            repo_path,
        )
        .expect("Failed to create worktree");
        if !output.status.success() {
            panic!(
                "Failed to create worktree: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        // Get git dir from worktree should return the worktree's git directory
        // (which is in .git/worktrees/<worktree-name>)
        let result = get_git_dir_in_dir(&worktree_path);
        assert!(result.is_ok());

        let git_dir = result.unwrap();
        assert!(git_dir.exists(), "Git directory should exist");
        assert!(git_dir.is_dir(), "Git directory should be a directory");
        assert!(
            git_dir.is_absolute(),
            "Git directory path should be absolute"
        );

        // The worktree's git dir should be in the main repo's .git/worktrees directory
        assert!(
            git_dir.starts_with(repo_path.join(".git").join("worktrees")),
            "Git directory should start with .git/worktrees"
        );
    }
}

const BACKPORT_DIR: &str = "git-backport";
const BACKPORT_PATCHES_DIR: &str = "patches";
const BACKPORT_STATE_FILE: &str = "state.json";

/// Returns the path to the git-backport directory.
pub(crate) fn get_backport_dir() -> Result<PathBuf, GitError> {
    get_git_dir().map(|git_dir| git_dir.join(BACKPORT_DIR))
}

/// Returns the path to the git-backport patches directory.
pub(crate) fn get_backport_patches_dir() -> Result<PathBuf, GitError> {
    get_backport_dir().map(|backport_dir| backport_dir.join(BACKPORT_PATCHES_DIR))
}

/// Returns the path to the git-backport state file.
pub(crate) fn get_backport_state_file() -> Result<PathBuf, GitError> {
    get_backport_dir().map(|backport_dir| backport_dir.join(BACKPORT_STATE_FILE))
}

/// Internal function that resolves a remote to a URL with an optional working directory.
///
/// `work_dir` is an optional working directory for the git command.
/// If `None`, the command runs in the current directory.
fn resolve_remote_url_in_dir(remote: &str, work_dir: &Path) -> Result<Url, GitError> {
    debug!("Resolving remote name or URL: {}", remote);

    if let Ok(url) = Url::parse(remote) {
        debug!("Remote is a URL: {}", url);
        return Ok(url);
    }

    if let Ok(url) = GitUrl::parse_to_url(remote) {
        debug!("Remote is a Git URL: {}", url);

        // Git-url-parse has a bug with git:// URL schemes so let's only use it for ssh-style URLs
        if url.scheme() == "ssh" {
            return Ok(url);
        }
    }

    debug!("Remote is not a URL, looking up using git remote get-url");

    // If it's not a URL, look it up using git remote get-url
    let output = Command::new("git")
        .current_dir(work_dir)
        .args(["remote", "get-url", remote])
        .output()
        .map_err(|e| {
            GitError::CommandFailed(format!("Failed to execute git remote get-url: {}", e))
        })?;

    if !output.status.success() {
        match output.status.code() {
            Some(2) => {
                return Err(GitError::RemoteNotFound(remote.to_string()));
            }
            _ => {
                return Err(GitError::CommandFailed(format!(
                    "git remote get-url failed: Code: {:?} Error: {}",
                    output.status.code(),
                    String::from_utf8_lossy(&output.stderr)
                )));
            }
        }
    }

    let url_str = String::from_utf8(output.stdout)
        .map_err(|e| GitError::CommandFailed(format!("Invalid UTF-8 in git output: {}", e)))?;

    let url_str_trimmed = url_str.trim();
    debug!("Remote URL: {}", url_str_trimmed);

    // Verify the resolved URL is valid
    Url::parse(url_str_trimmed).map_err(|_| GitError::InvalidUrl(url_str_trimmed.to_string()))
}

/// Resolves a remote to a URL. If the input is already a URL, returns it.
/// Otherwise, looks up the remote URL using `git remote get-url`.
pub(crate) fn resolve_remote_url(remote: &str) -> Result<Url, GitError> {
    resolve_remote_url_in_dir(remote, &current_dir().unwrap())
}

fn ref_exists_in_dir(branch: &str, work_dir: &Path) -> Result<bool, GitError> {
    let output = Command::new("git")
        .current_dir(work_dir)
        .args(["show-ref", "--branches", "--tags", "--quiet", branch])
        .output()
        .map_err(|e| GitError::CommandFailed(format!("Failed to execute git show-ref: {}", e)))?;

    // git show-ref --branches --tags --quiet exits with:
    // 0 if the ref exists (as a branch or tag)
    // 1 if the ref doesn't exist in either namespace
    // non-zero/one if there's an error
    match output.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(GitError::CommandFailed(format!(
                "git show-ref failed: Exit code: {:?}, Error: {}",
                output.status.code(),
                stderr
            )))
        }
    }
}

#[cfg_attr(not(test), expect(dead_code))]
pub(crate) fn ref_exists(branch: &str) -> Result<bool, GitError> {
    ref_exists_in_dir(branch, &current_dir().unwrap())
}

#[cfg(test)]
mod ref_exists_tests {
    use rstest::rstest;
    use tempfile::TempDir;

    use super::*;
    use crate::git::test_helpers::{git_repo, git_repo_with_commits};

    #[rstest]
    fn test_branch_exists_main(git_repo_with_commits: (TempDir, String, String)) {
        // Test that main branch exists
        let (git_repo, _, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        let result = ref_exists_in_dir("main", repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), true);
    }

    #[rstest]
    fn test_branch_exists_feature(git_repo_with_commits: (TempDir, String, String)) {
        // Test that feature branch exists
        let (git_repo, _, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        let result = ref_exists_in_dir("feature", repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), true);
    }

    #[rstest]
    fn test_branch_does_not_exist(git_repo_with_commits: (TempDir, String, String)) {
        // Test that a non-existent branch returns false
        let (git_repo, _, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        let result = ref_exists_in_dir("nonexistent-branch-12345", repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), false);
    }

    #[rstest]
    fn test_branch_exists_empty_repo(git_repo: TempDir) {
        // Test that a branch doesn't exist in an empty repo
        let repo_path = git_repo.path();

        // Set up the branch name but don't create any commits
        test_helpers::run_git_command(&["symbolic-ref", "HEAD", "refs/heads/main"], repo_path)
            .expect("Failed to set default branch to main");

        let result = ref_exists_in_dir("main", repo_path);
        // In an empty repo, main branch doesn't exist yet (no commits)
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), false);
    }

    #[rstest]
    fn test_branch_exists_after_commit(git_repo: TempDir) {
        // Test that a branch exists after creating a commit
        let repo_path = git_repo.path();

        // Set up the branch name
        test_helpers::run_git_command(&["symbolic-ref", "HEAD", "refs/heads/main"], repo_path)
            .expect("Failed to set default branch to main");

        // Create a file and commit
        std::fs::write(repo_path.join("file.txt"), "content").expect("Failed to create file.txt");
        test_helpers::run_git_command(&["add", "file.txt"], repo_path)
            .expect("Failed to add file.txt");
        let output = test_helpers::run_git_command(&["commit", "-m", "Initial commit"], repo_path)
            .expect("Failed to create commit");
        if !output.status.success() {
            panic!(
                "Failed to create commit: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        // Now main branch should exist
        let result = ref_exists_in_dir("main", repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), true);
    }

    #[rstest]
    fn test_branch_exists_multiple_branches(git_repo_with_commits: (TempDir, String, String)) {
        // Test that multiple branches exist
        let (git_repo, _, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        // Both main and feature should exist
        let main_result = ref_exists_in_dir("main", repo_path);
        assert!(main_result.is_ok());
        assert_eq!(main_result.unwrap(), true);

        let feature_result = ref_exists_in_dir("feature", repo_path);
        assert!(feature_result.is_ok());
        assert_eq!(feature_result.unwrap(), true);
    }

    #[rstest]
    fn test_tag_exists(git_repo_with_commits: (TempDir, String, String)) {
        // Test that a tag exists
        let (git_repo, main_commit, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        // Create a tag pointing to main
        let output = test_helpers::run_git_command(
            &["tag", "-a", "v1.0.0", "-m", "Version 1.0.0", &main_commit],
            repo_path,
        )
        .expect("Failed to create tag");
        if !output.status.success() {
            panic!(
                "Failed to create tag: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        // Verify the tag exists
        let result = ref_exists_in_dir("v1.0.0", repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), true);
    }

    #[rstest]
    fn test_tag_does_not_exist(git_repo_with_commits: (TempDir, String, String)) {
        // Test that a non-existent tag returns false
        let (git_repo, _, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        let result = ref_exists_in_dir("nonexistent-tag-v999", repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), false);
    }

    #[rstest]
    fn test_lightweight_tag_exists(git_repo_with_commits: (TempDir, String, String)) {
        // Test that a lightweight tag exists
        let (git_repo, main_commit, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        // Create a lightweight tag (no -a flag)
        let output = test_helpers::run_git_command(&["tag", "v1.0.0", &main_commit], repo_path)
            .expect("Failed to create lightweight tag");
        if !output.status.success() {
            panic!(
                "Failed to create lightweight tag: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        // Verify the lightweight tag exists
        let result = ref_exists_in_dir("v1.0.0", repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), true);
    }

    #[rstest]
    fn test_multiple_tags_exist(git_repo_with_commits: (TempDir, String, String)) {
        // Test that multiple tags exist
        let (git_repo, main_commit, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        // Create multiple tags
        for tag_name in ["v1.0.0", "v1.1.0", "v2.0.0"] {
            let output = test_helpers::run_git_command(&["tag", tag_name, &main_commit], repo_path)
                .expect(&format!("Failed to create tag {}", tag_name));
            if !output.status.success() {
                panic!(
                    "Failed to create tag {}: {}",
                    tag_name,
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }

        // Verify all tags exist
        for tag_name in ["v1.0.0", "v1.1.0", "v2.0.0"] {
            let result = ref_exists_in_dir(tag_name, repo_path);
            assert!(result.is_ok(), "Tag {} should exist", tag_name);
            assert_eq!(result.unwrap(), true, "Tag {} should return true", tag_name);
        }
    }

    #[rstest]
    fn test_tag_and_branch_with_same_name(git_repo_with_commits: (TempDir, String, String)) {
        // Test that we can distinguish between a tag and branch with the same name
        let (git_repo, main_commit, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        // Create a tag named "release"
        let output = test_helpers::run_git_command(&["tag", "release", &main_commit], repo_path)
            .expect("Failed to create tag");
        if !output.status.success() {
            panic!(
                "Failed to create tag: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        // Create a branch named "release"
        let output = test_helpers::run_git_command(&["branch", "release"], repo_path)
            .expect("Failed to create branch");
        if !output.status.success() {
            panic!(
                "Failed to create branch: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        // ref_exists_in_dir should find "release" since it exists as both a tag and branch
        let result = ref_exists_in_dir("release", repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), true);
    }
}

/// Internal function that checks if a commit exists in a given directory.
fn commit_exists_in_dir(commit: &Hash, work_dir: &Path) -> Result<bool, GitError> {
    let output = Command::new("git")
        .current_dir(work_dir)
        .args(["cat-file", "-e", commit.as_ref()])
        .output()
        .map_err(|e| GitError::CommandFailed(format!("Failed to execute git cat-file: {}", e)))?;

    // git cat-file -e commit <commit> exits with:
    // 0 if the commit exists
    // 1 if the commit doesn't exist
    // non-zero/one if there's an error (e.g., commit is invalid)
    match output.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(GitError::CommandFailed(format!(
                "git cat-file -e failed: Exit code: {:?}, Error: {}",
                output.status.code(),
                stderr
            )))
        }
    }
}

#[cfg_attr(not(test), expect(dead_code))]
pub(crate) fn commit_exists(commit: &Hash) -> Result<bool, GitError> {
    commit_exists_in_dir(commit, &current_dir().unwrap())
}

#[cfg(test)]
mod commit_exists_tests {
    use rstest::rstest;
    use tempfile::TempDir;

    use super::*;
    use crate::git::test_helpers::{git_repo, git_repo_with_commits};

    #[rstest]
    fn test_commit_exists_main(git_repo_with_commits: (TempDir, String, String)) {
        // Test that an existing commit is detected
        let (git_repo, main_commit, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        let hash = Hash::from_str(&main_commit).expect("Invalid commit hash");
        let result = commit_exists_in_dir(&hash, repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), true);
    }

    #[rstest]
    fn test_commit_exists_feature(git_repo_with_commits: (TempDir, String, String)) {
        // Test that a commit on feature branch exists
        let (git_repo, _, feature_commit) = git_repo_with_commits;
        let repo_path = git_repo.path();

        let hash = Hash::from_str(&feature_commit).expect("Invalid commit hash");
        let result = commit_exists_in_dir(&hash, repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), true);
    }

    #[rstest]
    fn test_commit_does_not_exist(git_repo_with_commits: (TempDir, String, String)) {
        // Test that a non-existent commit returns false
        let (git_repo, _, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        // Use a valid hash format but non-existent commit
        let hash = Hash::from_str("1234567890abcdef1234567890abcdef12345678")
            .expect("Invalid hash format");
        let result = commit_exists_in_dir(&hash, repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), false);
    }

    #[rstest]
    fn test_commit_exists_empty_repo(git_repo: TempDir) {
        // Test that commits don't exist in an empty repo
        let repo_path = git_repo.path();

        // Use a valid hash format but non-existent commit
        let hash = Hash::from_str("1234567890abcdef1234567890abcdef12345678")
            .expect("Invalid hash format");
        let result = commit_exists_in_dir(&hash, repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), false);
    }

    #[rstest]
    fn test_commit_exists_after_creating_commit(git_repo: TempDir) {
        // Test that a commit exists after creating it
        let repo_path = git_repo.path();

        // Create a file and commit
        std::fs::write(repo_path.join("file.txt"), "content").expect("Failed to create file.txt");
        test_helpers::run_git_command(&["add", "file.txt"], repo_path)
            .expect("Failed to add file.txt");
        let output = test_helpers::run_git_command(&["commit", "-m", "Initial commit"], repo_path)
            .expect("Failed to create commit");
        if !output.status.success() {
            panic!(
                "Failed to create commit: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        // Get the commit hash
        let output = test_helpers::run_git_command(&["rev-parse", "HEAD"], repo_path)
            .expect("Failed to get commit hash");
        if !output.status.success() {
            panic!(
                "Failed to get commit hash: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let commit_hash = String::from_utf8(output.stdout).expect("Invalid UTF-8 in commit hash");

        // Verify the commit exists
        let hash = Hash::from_str(commit_hash.trim()).expect("Invalid commit hash");
        let result = commit_exists_in_dir(&hash, repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), true);
    }

    #[rstest]
    fn test_commit_exists_short_hash(git_repo_with_commits: (TempDir, String, String)) {
        // Test that short commit hashes work
        let (git_repo, main_commit, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        // Use a shortened version of the commit hash (first 8 characters)
        let short_hash = &main_commit[..8.min(main_commit.len())];
        let hash = Hash::from_str(short_hash).expect("Invalid hash format");
        let result = commit_exists_in_dir(&hash, repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), true);
    }
}

/// Internal function that checks if a commit is part of a given branch with an optional working
/// directory.
///
/// `work_dir` is an optional working directory for the git command.
/// If `None`, the command runs in the current directory.
/// Returns `Ok(true)` if the commit is part of the branch, `Ok(false)` otherwise.
fn is_commit_in_ref_in_dir(
    commit: &Hash,
    ref_name: &str,
    work_dir: &Path,
) -> Result<bool, GitError> {
    if !ref_exists_in_dir(ref_name, work_dir).unwrap() {
        return Err(GitError::RefNotFound(ref_name.to_string()));
    }

    if !commit_exists_in_dir(commit, work_dir).unwrap() {
        return Err(GitError::CommitNotFound(commit.as_ref().to_string()));
    }

    // Use git merge-base --is-ancestor to check if the commit is an ancestor of the ref
    // This returns true if the commit is part of the branch's history
    let output = Command::new("git")
        .current_dir(work_dir)
        .args(["merge-base", "--is-ancestor", commit.as_ref(), ref_name])
        .output()
        .map_err(|e| {
            GitError::CommandFailed(format!(
                "Failed to execute git merge-base --is-ancestor: {}",
                e
            ))
        })?;

    // git merge-base --is-ancestor exits with:
    // 0 if commit is an ancestor of ref (commit is in ref)
    // 1 if commit is not an ancestor of ref (commit is not in ref)
    // non-zero/one if there's an error (e.g., commit or branch doesn't exist)
    match output.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(GitError::CommandFailed(format!(
                "git merge-base --is-ancestor failed: Exit code: {:?}, Error: {}",
                output.status.code(),
                stderr
            )))
        }
    }
}

/// Checks if a commit is part of a given branch.
/// Returns `Ok(true)` if the commit is part of the branch, `Ok(false)` otherwise.
pub(crate) fn is_commit_in_ref(commit: &Hash, ref_name: &str) -> Result<bool, GitError> {
    is_commit_in_ref_in_dir(commit, ref_name, &current_dir().unwrap())
}

#[cfg(test)]
mod is_commit_in_branch_tests {
    use rstest::rstest;
    use tempfile::TempDir;

    use super::*;
    use crate::git::test_helpers::git_repo_with_commits;

    #[rstest]
    fn test_commit_in_branch(git_repo_with_commits: (TempDir, String, String)) {
        // Test that a commit on main branch is detected as being in main
        let (git_repo, main_commit, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        let hash = Hash::from_str(&main_commit).expect("Invalid commit hash");
        let result = is_commit_in_ref_in_dir(&hash, "main", repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), true);
    }

    #[rstest]
    fn test_commit_not_in_branch(git_repo_with_commits: (TempDir, String, String)) {
        // Test that a commit on feature branch is NOT in main
        let (git_repo, _, feature_commit) = git_repo_with_commits;
        let repo_path = git_repo.path();

        let hash = Hash::from_str(&feature_commit).expect("Invalid commit hash");
        let result = is_commit_in_ref_in_dir(&hash, "main", repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), false);
    }

    #[rstest]
    fn test_commit_in_feature_branch(git_repo_with_commits: (TempDir, String, String)) {
        // Test that a commit on feature branch IS in the feature branch
        let (git_repo, _, feature_commit) = git_repo_with_commits;
        let repo_path = git_repo.path();

        let hash = Hash::from_str(&feature_commit).expect("Invalid commit hash");
        let result = is_commit_in_ref_in_dir(&hash, "feature", repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), true);
    }

    #[rstest]
    fn test_commit_ancestor_in_branch(git_repo_with_commits: (TempDir, String, String)) {
        // Test that an ancestor commit (first commit) is in main branch
        let (git_repo, _, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        // Get the first commit (parent of the second commit on main)
        let output = test_helpers::run_git_command(&["rev-parse", "main~1"], repo_path)
            .expect("Failed to get ancestor commit hash");
        if !output.status.success() {
            panic!(
                "Failed to get ancestor commit hash: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let ancestor_commit =
            String::from_utf8(output.stdout).expect("Invalid UTF-8 in commit hash");

        let hash = Hash::from_str(ancestor_commit.trim()).expect("Invalid commit hash");
        let result = is_commit_in_ref_in_dir(&hash, "main", repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), true);
    }

    #[rstest]
    fn test_invalid_commit_hash(git_repo_with_commits: (TempDir, String, String)) {
        // Test with a non-existent commit hash
        let (git_repo, _, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        // Use a valid hash format but non-existent commit
        let hash = Hash::from_str("1234567890abcdef1234567890abcdef12345678")
            .expect("Invalid hash format");
        let result = is_commit_in_ref_in_dir(&hash, "main", repo_path);
        assert!(result.is_err());
        match result.unwrap_err() {
            GitError::CommitNotFound(_) => {}
            _ => panic!("Expected CommitNotFound error"),
        }
    }

    #[rstest]
    fn test_invalid_branch_name(git_repo_with_commits: (TempDir, String, String)) {
        let (git_repo, main_commit, _) = git_repo_with_commits;
        // Test with a non-existent branch name
        let repo_path = git_repo.path();

        let hash = Hash::from_str(&main_commit).expect("Invalid commit hash");
        let result = is_commit_in_ref_in_dir(&hash, "nonexistent-branch-12345", repo_path);
        // Should return an error because the branch doesn't exist
        assert!(result.is_err());
        match result.unwrap_err() {
            GitError::RefNotFound(_) => {}
            _ => panic!("Expected CommandFailed error"),
        }
    }

    #[rstest]
    fn test_commit_in_tag(git_repo_with_commits: (TempDir, String, String)) {
        // Test that a commit pointed to by a tag is detected as being in the tag
        let (git_repo, main_commit, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        // Create a lightweight tag pointing to the main commit
        let output = test_helpers::run_git_command(&["tag", "v1.0.0", &main_commit], repo_path)
            .expect("Failed to create tag");
        if !output.status.success() {
            panic!(
                "Failed to create tag: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let hash = Hash::from_str(&main_commit).expect("Invalid commit hash");
        let result = is_commit_in_ref_in_dir(&hash, "v1.0.0", repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), true);
    }

    #[rstest]
    fn test_commit_not_in_tag(git_repo_with_commits: (TempDir, String, String)) {
        // Test that a commit not pointed to by a tag is not detected as being in the tag
        let (git_repo, main_commit, feature_commit) = git_repo_with_commits;
        let repo_path = git_repo.path();

        // Create a tag pointing to the main commit
        let output = test_helpers::run_git_command(&["tag", "v1.0.0", &main_commit], repo_path)
            .expect("Failed to create tag");
        if !output.status.success() {
            panic!(
                "Failed to create tag: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        // Check that feature commit is not in the tag
        let hash = Hash::from_str(&feature_commit).expect("Invalid commit hash");
        let result = is_commit_in_ref_in_dir(&hash, "v1.0.0", repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), false);
    }

    #[rstest]
    fn test_commit_ancestor_in_tag(git_repo_with_commits: (TempDir, String, String)) {
        // Test that an ancestor commit is detected as being in a tag that points to its descendant
        let (git_repo, main_commit, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        // Create a tag pointing to the main commit (which is the second commit)
        let output = test_helpers::run_git_command(&["tag", "v1.0.0", &main_commit], repo_path)
            .expect("Failed to create tag");
        if !output.status.success() {
            panic!(
                "Failed to create tag: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        // Get the first commit (ancestor of main_commit)
        let output = test_helpers::run_git_command(&["rev-parse", "main~1"], repo_path)
            .expect("Failed to get ancestor commit hash");
        if !output.status.success() {
            panic!(
                "Failed to get ancestor commit hash: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let ancestor_commit =
            String::from_utf8(output.stdout).expect("Invalid UTF-8 in commit hash");

        let hash = Hash::from_str(ancestor_commit.trim()).expect("Invalid commit hash");
        let result = is_commit_in_ref_in_dir(&hash, "v1.0.0", repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), true);
    }

    #[rstest]
    fn test_commit_in_annotated_tag(git_repo_with_commits: (TempDir, String, String)) {
        // Test that a commit pointed to by an annotated tag is detected as being in the tag
        let (git_repo, main_commit, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        // Create an annotated tag pointing to the main commit
        let output = test_helpers::run_git_command(
            &["tag", "-a", "-m", "Release v1.0.0", "v1.0.0", &main_commit],
            repo_path,
        )
        .expect("Failed to create annotated tag");
        if !output.status.success() {
            panic!(
                "Failed to create annotated tag: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let hash = Hash::from_str(&main_commit).expect("Invalid commit hash");
        let result = is_commit_in_ref_in_dir(&hash, "v1.0.0", repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), true);
    }

    #[rstest]
    fn test_invalid_tag_name(git_repo_with_commits: (TempDir, String, String)) {
        // Test with a non-existent tag name
        let (git_repo, main_commit, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        let hash = Hash::from_str(&main_commit).expect("Invalid commit hash");
        let result = is_commit_in_ref_in_dir(&hash, "nonexistent-tag-12345", repo_path);
        // Should return an error because the tag doesn't exist
        assert!(result.is_err());
        match result.unwrap_err() {
            GitError::RefNotFound(_) => {}
            _ => panic!("Expected RefNotFound error"),
        }
    }
}

/// Retrieves a commit title for a given commit hash.
/// The title is the first line of the commit message.
fn get_commit_title_in_dir(commit: &Hash, work_dir: &Path) -> Result<String, GitError> {
    if !commit_exists_in_dir(commit, work_dir).unwrap() {
        return Err(GitError::CommitNotFound(commit.as_ref().to_string()));
    }

    let output = Command::new("git")
        .current_dir(work_dir)
        .args(["show", "--format=format:%s", "--no-patch", commit.as_ref()])
        .output()
        .map_err(|e| {
            GitError::CommandFailed(format!(
                "Failed to execute git show --format=format:%s: {}",
                e
            ))
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(GitError::CommandFailed(format!(
            "git show --format=medium failed: {}",
            stderr
        )));
    }

    let title = String::from_utf8(output.stdout)
        .map_err(|e| GitError::CommandFailed(format!("Invalid UTF-8 in git output: {}", e)))?;

    Ok(title)
}

/// Retrieves a commit title for a given commit hash.
/// The title is the first line of the commit message.
pub(crate) fn get_commit_title(commit: &Hash) -> Result<String, GitError> {
    get_commit_title_in_dir(commit, &current_dir().unwrap())
}

#[cfg(test)]
mod get_commit_title_tests {
    use rstest::rstest;
    use tempfile::TempDir;

    use super::*;
    use crate::git::test_helpers::{git_repo, git_repo_with_commits};

    #[rstest]
    fn test_get_commit_title_main(git_repo_with_commits: (TempDir, String, String)) {
        // Test retrieving commit title for main commit
        let (git_repo, main_commit, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        let hash = Hash::from_str(&main_commit).expect("Invalid commit hash");
        let result = get_commit_title_in_dir(&hash, repo_path);
        assert!(result.is_ok());

        assert_eq!(result.unwrap(), "Second commit on main");
    }

    #[rstest]
    fn test_get_commit_title_with_multiline(git_repo: TempDir) {
        // Test retrieving commit title with multiline message
        let repo_path = git_repo.path();

        // Create a commit with a multiline message
        std::fs::write(repo_path.join("file.txt"), "content").expect("Failed to create file.txt");
        test_helpers::run_git_command(&["add", "file.txt"], repo_path)
            .expect("Failed to add file.txt");

        // Create commit with multiline message using -m multiple times
        let output = test_helpers::run_git_command(
            &[
                "commit",
                "-m",
                "First line of commit message",
                "-m",
                "Second line of commit message",
                "-m",
                "Third line of commit message",
            ],
            repo_path,
        )
        .expect("Failed to create commit");
        if !output.status.success() {
            panic!(
                "Failed to create commit: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        // Get the commit hash
        let output = test_helpers::run_git_command(&["rev-parse", "HEAD"], repo_path)
            .expect("Failed to get commit hash");
        if !output.status.success() {
            panic!(
                "Failed to get commit hash: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let commit_hash = String::from_utf8(output.stdout).expect("Invalid UTF-8 in commit hash");

        let hash = Hash::from_str(commit_hash.trim()).expect("Invalid commit hash");
        let result = get_commit_title_in_dir(&hash, repo_path);
        assert!(result.is_ok());

        assert_eq!(result.unwrap(), "First line of commit message");
    }

    #[rstest]
    fn test_get_commit_title_invalid_hash(git_repo_with_commits: (TempDir, String, String)) {
        // Test with a non-existent commit hash
        let (git_repo, _, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        let hash = Hash::from_str("1234567890abcdef1234567890abcdef12345678")
            .expect("Invalid hash format");
        let result = get_commit_title_in_dir(&hash, repo_path);
        assert!(result.is_err());
        match result.unwrap_err() {
            GitError::CommitNotFound(_) => {}
            _ => panic!("Expected CommitNotFound error"),
        }
    }

    #[rstest]
    fn test_get_commit_title_short_hash(git_repo_with_commits: (TempDir, String, String)) {
        // Test with a short commit hash
        let (git_repo, main_commit, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        let hash = Hash::from_str(&main_commit).expect("Invalid commit hash");
        let result = get_commit_title_in_dir(&hash, repo_path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "Second commit on main");
    }
}
/// Retrieves a commit message in medium format for a given commit hash.
/// Medium format includes commit hash, author, date, and commit message.
fn get_commit_message_in_dir(commit: &Hash, work_dir: &Path) -> Result<String, GitError> {
    if !commit_exists_in_dir(commit, work_dir).unwrap() {
        return Err(GitError::CommitNotFound(commit.as_ref().to_string()));
    }

    let output = Command::new("git")
        .current_dir(work_dir)
        .args(["show", "--format=medium", "--no-patch", commit.as_ref()])
        .output()
        .map_err(|e| {
            GitError::CommandFailed(format!("Failed to execute git show --format=medium: {}", e))
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(GitError::CommandFailed(format!(
            "git show --format=medium failed: {}",
            stderr
        )));
    }

    let message = String::from_utf8(output.stdout)
        .map_err(|e| GitError::CommandFailed(format!("Invalid UTF-8 in git output: {}", e)))?;

    Ok(message)
}

/// Retrieves a commit message in medium format for a given commit hash.
/// Medium format includes commit hash, author, date, and commit message.
pub(crate) fn get_commit_message(commit: &Hash) -> Result<String, GitError> {
    get_commit_message_in_dir(commit, &current_dir().unwrap())
}

#[cfg(test)]
mod get_commit_message_tests {
    use rstest::rstest;
    use tempfile::TempDir;

    use super::*;
    use crate::git::test_helpers::{git_repo, git_repo_with_commits};

    #[rstest]
    fn test_get_commit_message_main(git_repo_with_commits: (TempDir, String, String)) {
        // Test retrieving commit message in medium format for main commit
        let (git_repo, main_commit, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        let hash = Hash::from_str(&main_commit).expect("Invalid commit hash");
        let result = get_commit_message_in_dir(&hash, repo_path);
        assert!(result.is_ok());

        assert_eq!(
            result.unwrap(),
            format!(
                "\
commit {main_commit}
Author: Test User <test@example.com>
Date:   1970-01-01 00:00:00 +0000

    Second commit on main
"
            )
        );
    }

    #[rstest]
    fn test_get_commit_message_with_multiline(git_repo: TempDir) {
        // Test retrieving commit message with multiline message
        let repo_path = git_repo.path();

        // Create a commit with a multiline message
        std::fs::write(repo_path.join("file.txt"), "content").expect("Failed to create file.txt");
        test_helpers::run_git_command(&["add", "file.txt"], repo_path)
            .expect("Failed to add file.txt");

        // Create commit with multiline message using -m multiple times
        let output = test_helpers::run_git_command(
            &[
                "commit",
                "-m",
                "First line of commit message",
                "-m",
                "Second line of commit message",
                "-m",
                "Third line of commit message",
            ],
            repo_path,
        )
        .expect("Failed to create commit");
        if !output.status.success() {
            panic!(
                "Failed to create commit: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        // Get the commit hash
        let output = test_helpers::run_git_command(&["rev-parse", "HEAD"], repo_path)
            .expect("Failed to get commit hash");
        if !output.status.success() {
            panic!(
                "Failed to get commit hash: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let commit_hash = String::from_utf8(output.stdout)
            .expect("Invalid UTF-8 in commit hash")
            .trim()
            .to_string();

        let hash = Hash::from_str(&commit_hash).expect("Invalid commit hash");
        let result = get_commit_message_in_dir(&hash, repo_path);
        assert!(result.is_ok());

        assert_eq!(
            result.unwrap(),
            format!(
                "\
commit {commit_hash}
Author: Test User <test@example.com>
Date:   1970-01-01 00:00:00 +0000

    First line of commit message
    
    Second line of commit message
    
    Third line of commit message
"
            )
        );
    }

    #[rstest]
    fn test_get_commit_message_invalid_hash(git_repo_with_commits: (TempDir, String, String)) {
        // Test with a non-existent commit hash
        let (git_repo, _, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        // Use a valid hash format but non-existent commit
        let hash = Hash::from_str("1234567890abcdef1234567890abcdef12345678")
            .expect("Invalid hash format");
        let result = get_commit_message_in_dir(&hash, repo_path);
        assert!(result.is_err());
        match result.unwrap_err() {
            GitError::CommitNotFound(_) => {}
            _ => panic!("Expected CommitNotFound error"),
        }
    }

    #[rstest]
    fn test_get_commit_message_short_hash(git_repo_with_commits: (TempDir, String, String)) {
        // Test retrieving commit message using a short hash
        let (git_repo, main_commit, _) = git_repo_with_commits;
        let repo_path = git_repo.path();

        // Use first 7 characters of the hash (minimum valid short hash)
        let short_hash = &main_commit[..7];
        let hash = Hash::from_str(short_hash).expect("Invalid hash format");
        let result = get_commit_message_in_dir(&hash, repo_path);
        assert!(result.is_ok());

        assert_eq!(
            result.unwrap(),
            format!(
                "\
commit {main_commit}
Author: Test User <test@example.com>
Date:   1970-01-01 00:00:00 +0000

    Second commit on main
"
            )
        );
    }
}

#[cfg(test)]
mod test_helpers {
    use std::{
        path::Path,
        process::{Command, Output},
        str::FromStr,
    };

    use jiff::{Timestamp, fmt::rfc2822, tz::TimeZone};
    use rstest::fixture;
    use tempfile::TempDir;

    use super::{GitError, Hash};

    pub(super) const ORIGIN_REMOTE_URL: &str = "https://github.com/user/repo.git";

    /// Fixture that creates a temporary git repository with basic configuration
    #[fixture]
    pub(super) fn git_repo() -> TempDir {
        let temp_dir = TempDir::new().expect("Failed to create temp directory");
        let repo_path = temp_dir.path();

        // Initialize a git repository
        run_git_command(&["init"], repo_path).expect("Failed to initialize git repo");

        // Configure git user (required for git commands)
        run_git_command(&["config", "user.name", "Test User"], repo_path)
            .expect("Failed to configure git user name");
        run_git_command(&["config", "user.email", "test@example.com"], repo_path)
            .expect("Failed to configure git user email");

        temp_dir
    }

    /// Fixture that creates a temporary git repository with an "origin" remote
    #[fixture]
    pub(super) fn git_repo_with_origin(git_repo: TempDir) -> TempDir {
        // Add a remote named "origin"
        run_git_command(
            &["remote", "add", "origin", ORIGIN_REMOTE_URL],
            git_repo.path(),
        )
        .expect("Failed to add remote");

        git_repo
    }

    pub(super) fn run_git_command(args: &[&str], work_dir: &Path) -> Result<Output, GitError> {
        let epoch_date =
            rfc2822::to_string(&Timestamp::UNIX_EPOCH.to_zoned(TimeZone::UTC)).unwrap();

        Command::new("git")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_DATE", &epoch_date)
            .env("GIT_COMMITTER_DATE", &epoch_date)
            .current_dir(work_dir)
            .args(args)
            .output()
            .map_err(|e| GitError::CommandFailed(format!("Failed to execute git command: {}", e)))
    }

    /// Fixture that creates a git repository with commits on main and a feature branch
    #[fixture]
    pub(super) fn git_repo_with_commits(git_repo: TempDir) -> (TempDir, String, String) {
        let repo_path = git_repo.path();

        // Initialize with main as the default branch name
        run_git_command(&["symbolic-ref", "HEAD", "refs/heads/main"], repo_path)
            .expect("Failed to set default branch to main");

        // Create initial commit on main
        std::fs::write(repo_path.join("file1.txt"), "content1")
            .expect("Failed to create file1.txt");
        run_git_command(&["add", "file1.txt"], repo_path).expect("Failed to add file1.txt");
        let output = run_git_command(&["commit", "-m", "Initial commit on main"], repo_path)
            .expect("Failed to create initial commit");
        if !output.status.success() {
            panic!(
                "Failed to create initial commit: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        // Get the first commit hash (use full hash, not abbreviated)
        let output = run_git_command(&["rev-parse", "HEAD"], repo_path)
            .expect("Failed to get first commit hash");
        if !output.status.success() {
            panic!(
                "Failed to get first commit hash: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let first_commit = String::from_utf8(output.stdout)
            .expect("Invalid UTF-8 in commit hash")
            .trim()
            .to_string();

        // Verify it's a valid hash
        Hash::from_str(&first_commit).expect("First commit hash is invalid");

        // Create a second commit on main
        std::fs::write(repo_path.join("file2.txt"), "content2")
            .expect("Failed to create file2.txt");
        run_git_command(&["add", "file2.txt"], repo_path).expect("Failed to add file2.txt");
        let output = run_git_command(&["commit", "-m", "Second commit on main"], repo_path)
            .expect("Failed to create second commit");
        if !output.status.success() {
            panic!(
                "Failed to create second commit: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        // Get the second commit hash
        let output = run_git_command(&["rev-parse", "HEAD"], repo_path)
            .expect("Failed to get second commit hash");
        if !output.status.success() {
            panic!(
                "Failed to get second commit hash: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let second_commit = String::from_utf8(output.stdout)
            .expect("Invalid UTF-8 in commit hash")
            .trim()
            .to_string();

        // Verify it's a valid hash
        Hash::from_str(&second_commit).expect("Second commit hash is invalid");

        // Create and checkout a feature branch from the first commit
        let output = run_git_command(&["checkout", "-b", "feature", &first_commit], repo_path)
            .expect("Failed to create feature branch");
        if !output.status.success() {
            panic!(
                "Failed to create feature branch: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        // Create a commit on the feature branch
        std::fs::write(repo_path.join("file3.txt"), "content3")
            .expect("Failed to create file3.txt");
        run_git_command(&["add", "file3.txt"], repo_path).expect("Failed to add file3.txt");
        let output = run_git_command(&["commit", "-m", "Commit on feature branch"], repo_path)
            .expect("Failed to create commit on feature branch");
        if !output.status.success() {
            panic!(
                "Failed to create commit on feature branch: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        // Get the feature branch commit hash
        let output = run_git_command(&["rev-parse", "HEAD"], repo_path)
            .expect("Failed to get feature branch commit hash");
        if !output.status.success() {
            panic!(
                "Failed to get feature branch commit hash: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let feature_commit = String::from_utf8(output.stdout)
            .expect("Invalid UTF-8 in commit hash")
            .trim()
            .to_string();

        // Verify it's a valid hash
        Hash::from_str(&feature_commit).expect("Feature commit hash is invalid");

        // Switch back to main
        let output = run_git_command(&["checkout", "main"], repo_path)
            .expect("Failed to switch back to main");
        if !output.status.success() {
            panic!(
                "Failed to switch back to main: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        (git_repo, second_commit, feature_commit)
    }
}

#[cfg(test)]
mod resolve_remote_url_tests {
    use rstest::rstest;
    use tempfile::TempDir;
    use test_log::test;

    use super::*;
    use crate::git::test_helpers::{ORIGIN_REMOTE_URL, git_repo, git_repo_with_origin};

    #[test]
    #[rstest]
    fn test_resolve_http_url() {
        // Test that a valid HTTP URL is returned as-is
        let url_str = "http://example.com/repo.git";
        let result = resolve_remote_url(url_str);
        assert!(result.is_ok());
        let url = result.unwrap();
        assert_eq!(url.as_str(), url_str);
    }

    #[test]
    #[rstest]
    fn test_resolve_https_url() {
        // Test that a valid HTTPS URL is returned as-is
        let url_str = "https://github.com/user/repo.git";
        let result = resolve_remote_url(url_str);
        assert!(result.is_ok());
        let url = result.unwrap();
        assert_eq!(url.as_str(), url_str);
    }

    #[test]
    #[rstest]
    fn test_resolve_ssh_url() {
        // Test that a valid SSH URL is returned as-is
        let url_str = "ssh://git@github.com/user/repo.git";
        let result = resolve_remote_url(url_str);
        assert!(result.is_ok());
        let url = result.unwrap();
        assert_eq!(url.as_str(), url_str);
    }

    #[test]
    #[rstest]
    fn test_resolve_git_protocol_url() {
        // Test that a valid git:// URL is returned as-is
        let url_str = "git://example.com/repo.git";
        let result = resolve_remote_url(url_str);
        assert!(result.is_ok());
        let url = result.unwrap();
        assert_eq!(url.as_str(), url_str);
    }

    #[test]
    #[rstest]
    fn test_resolve_url_with_path() {
        // Test URL with a path component
        let url_str = "https://github.com/user/repo.git/subpath";
        let result = resolve_remote_url(url_str);
        assert!(result.is_ok());
        let url = result.unwrap();
        assert_eq!(url.as_str(), url_str);
    }

    #[test]
    #[rstest]
    fn test_resolve_existing_remote(git_repo_with_origin: TempDir) {
        // Test resolving an existing git remote
        let repo_path = git_repo_with_origin.path();

        // Test resolving the remote
        let result = resolve_remote_url_in_dir("origin", repo_path);
        assert!(result.is_ok());
        let url = result.unwrap();
        assert_eq!(url.as_str(), ORIGIN_REMOTE_URL);
    }

    #[test]
    #[rstest]
    fn test_resolve_nonexistent_remote(git_repo: TempDir) {
        // Test resolving a non-existent git remote
        let repo_path = git_repo.path();

        // Test resolving a non-existent remote
        let result = resolve_remote_url_in_dir("nonexistent-remote-12345", repo_path);
        assert!(result.is_err());
        match result.unwrap_err() {
            GitError::RemoteNotFound(name) => {
                assert_eq!(name, "nonexistent-remote-12345");
            }
            _ => panic!("Expected RemoteNotFound"),
        }
    }

    #[test]
    #[rstest]
    fn test_resolve_empty_string() {
        // Test that an empty string is handled
        let result = resolve_remote_url("");
        assert!(result.is_err());
        // Empty string is not a valid URL, so it will try to look it up as a remote
        match result.unwrap_err() {
            GitError::RemoteNotFound(_) => {}
            GitError::CommandFailed(_) => {}
            _ => panic!("Expected RemoteNotFound or CommandFailed"),
        }
    }
}

pub(crate) fn prepare_patch(
    tmp_dir: &Path,
    jira: &Url,
    cves: &[Cve],
    remote_url: &Url,
    ref_name: &str,
    hash: &Hash,
) -> Result<PathBuf, GitError> {
    let author = Command::new("git")
        .args(["config", "user.name"])
        .output()
        .map_err(|e| {
            GitError::CommandFailed(format!("Failed to execute git config user.name: {}", e))
        })?;
    if !author.status.success() {
        panic!(
            "Failed to get author name: {}",
            String::from_utf8_lossy(&author.stderr)
        );
    }

    let author = String::from_utf8(author.stdout)
        .expect("Invalid UTF-8 in author name")
        .trim()
        .to_string();

    let email = Command::new("git")
        .args(["config", "user.email"])
        .output()
        .map_err(|e| {
            GitError::CommandFailed(format!("Failed to execute git config user.email: {}", e))
        })?;
    if !email.status.success() {
        panic!(
            "Failed to get email: {}",
            String::from_utf8_lossy(&email.stderr)
        );
    }
    let email = String::from_utf8(email.stdout)
        .expect("Invalid UTF-8 in email")
        .trim()
        .to_string();
    let date = rfc2822::to_string(&Zoned::now()).unwrap();

    let title = get_commit_title(hash).unwrap();
    let message = get_commit_message(hash).unwrap();
    let cve_lines = cve::header_lines(cves);

    let message = format!(
        "\
From {} Thu Jan  1 00:00:00 1970
From: {author} <{email}>
Date: {date}
Subject: [PATCH] {title}

JIRA: {jira}
{cve_lines}Upstream Status: {remote_url} {ref_name}

{message}

Signed-off-by: {author} <{email}>
---
    ",
        hash.as_ref()
    );

    let patch_file_path = tmp_dir.join(format!("{}.patch", hash.as_ref()));

    println!("Patch file path: {}", patch_file_path.display());

    let mut patch_file = File::create(&patch_file_path).expect("Failed to create patch file");
    patch_file
        .write_all(message.as_bytes())
        .expect("Failed to write message to patch file");

    let output = Command::new("git")
        .args(["diff-tree", "-p", hash.as_ref()])
        .stdout(patch_file)
        .output()
        .map_err(|e| GitError::CommandFailed(format!("Failed to execute git diff-tree: {}", e)))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(GitError::CommandFailed(format!(
            "git diff-tree failed: {}",
            stderr
        )));
    }

    Ok(patch_file_path)
}

pub(crate) fn do_commit(patch_file_path: &Path) -> Result<Hash, GitError> {
    let output = Command::new("git")
        .args(["am", "-3", patch_file_path.to_str().unwrap()])
        .output()
        .map_err(|e| GitError::CommandFailed(format!("Failed to execute git am: {}", e)))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(GitError::CommandFailed(format!(
            "git am failed: {}",
            stderr
        )));
    }

    // Get the new commit hash
    let output = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|e| {
            GitError::CommandFailed(format!("Failed to execute git rev-parse HEAD: {}", e))
        })?;
    if !output.status.success() {
        panic!(
            "Failed to get feature branch commit hash: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    Ok(Hash::from_str(
        String::from_utf8(output.stdout)
            .expect("Invalid UTF-8 in commit hash")
            .trim(),
    )
    .expect("New commit hash is invalid"))
}
