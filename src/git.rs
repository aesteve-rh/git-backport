use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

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
