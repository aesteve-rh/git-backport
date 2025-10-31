use std::{env::current_dir, path::Path, process::Command, str::FromStr};

use git_url_parse::GitUrl;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::debug;
use url::Url;

/// Error type for parsing hash or URL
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

    #[error("Remote '{0}' not found")]
    RemoteNotFound(String),

    #[error("Invalid remote URL: {0}")]
    InvalidUrl(String),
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

#[cfg(test)]
mod test_helpers {
    use std::{
        path::Path,
        process::{Command, Output},
    };

    use rstest::fixture;
    use tempfile::TempDir;

    use super::GitError;

    pub(super) const ORIGIN_REMOTE_URL: &str = "https://github.com/user/repo.git";

    /// Fixture that creates a temporary git repository with basic configuration
    #[fixture]
    pub(super) fn git_repo() -> TempDir {
        let temp_dir = TempDir::new().expect("Failed to create temp directory");
        let repo_path = temp_dir.path();

        // Initialize a git repository
        run_git_command(&["init"], repo_path).expect("Failed to initialize git repo");

        run_git_command(&["config", "user.name", "Test User"], repo_path)
            .expect("Failed to configure git user name");
        run_git_command(&["config", "user.email", "test@example.com"], repo_path)
            .expect("Failed to configure git user email");

        temp_dir
    }

    /// Fixture that creates a temporary git repository with an "origin" remote
    #[fixture]
    pub(super) fn git_repo_with_origin(git_repo: TempDir) -> TempDir {
        run_git_command(
            &["remote", "add", "origin", ORIGIN_REMOTE_URL],
            git_repo.path(),
        )
        .expect("Failed to add remote");

        git_repo
    }

    pub(super) fn run_git_command(args: &[&str], work_dir: &Path) -> Result<Output, GitError> {
        Command::new("git")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .current_dir(work_dir)
            .args(args)
            .output()
            .map_err(|e| GitError::CommandFailed(format!("Failed to execute git command: {}", e)))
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
