use std::str::FromStr;

use crate::git::ParseError;

/// A newtype wrapper around a string that represents a CVE identifier
///
/// CVE identifiers are represented as strings in the format of "CVE-<year>-<sequence>"
/// where year has 4 digits and sequence has at least 4 digits
///
/// Example: "CVE-2024-56625"
///
/// The "CVE" prefix is normalized to uppercase
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Cve(String);

impl FromStr for Cve {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err(ParseError::Empty);
        }

        let malformed = || ParseError::MalformedInput(s.to_string());

        let rest = s
            .get(..4)
            .filter(|prefix| prefix.eq_ignore_ascii_case("CVE-"))
            .map(|_| &s[4..])
            .ok_or_else(malformed)?;
        let (year, sequence) = rest.split_once('-').ok_or_else(malformed)?;
        let all_digits = |part: &str| part.chars().all(|c| c.is_ascii_digit());

        if year.len() != 4 || !all_digits(year) || sequence.len() < 4 || !all_digits(sequence) {
            return Err(malformed());
        }

        Ok(Self(format!("CVE-{year}-{sequence}")))
    }
}

impl AsRef<str> for Cve {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Formats the patch header lines recording the given CVEs
///
/// There is one "CVE: <id>" line per CVE, meant to be placed right after the "JIRA:" line
///
/// Returns an empty string when there are no CVEs
pub(crate) fn header_lines(cves: &[Cve]) -> String {
    cves.iter()
        .map(|cve| format!("CVE: {}\n", cve.as_ref()))
        .collect()
}

#[cfg(test)]
mod cve_tests {
    use rstest::rstest;
    use test_log::test;

    use super::*;

    #[test]
    #[rstest]
    fn test_valid_cve() {
        // Test a CVE with a 5 digit sequence number
        let cve = "CVE-2024-56625";
        let result = Cve::from_str(cve);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().as_ref(), cve);
    }

    #[test]
    #[rstest]
    fn test_valid_cve_4_digit_sequence() {
        // Test a CVE with the shortest allowed sequence number
        let cve = "CVE-2026-1234";
        let result = Cve::from_str(cve);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().as_ref(), cve);
    }

    #[test]
    #[rstest]
    fn test_lowercase_cve_is_normalized() {
        // Test that a lowercase prefix is normalized to uppercase
        let result = Cve::from_str("cve-2025-38003");
        assert!(result.is_ok());
        assert_eq!(result.unwrap().as_ref(), "CVE-2025-38003");
    }

    #[test]
    #[rstest]
    fn test_empty_string() {
        // Test empty string (should be invalid)
        let result = Cve::from_str("");
        assert!(result.is_err());
        match result.unwrap_err() {
            ParseError::Empty => (),
            _ => panic!("Expected Empty variant"),
        }
    }

    #[test]
    #[rstest]
    fn test_missing_prefix() {
        // Test a CVE without the "CVE-" prefix
        let no_prefix = "2024-56625";
        let result = Cve::from_str(no_prefix);
        assert!(result.is_err());
        match result.unwrap_err() {
            ParseError::MalformedInput(input) => {
                assert_eq!(input, no_prefix);
            }
            _ => panic!("Expected MalformedInput variant"),
        }
    }

    #[test]
    #[rstest]
    fn test_missing_sequence() {
        // Test a CVE without a sequence number
        let no_sequence = "CVE-2024";
        let result = Cve::from_str(no_sequence);
        assert!(result.is_err());
        match result.unwrap_err() {
            ParseError::MalformedInput(input) => {
                assert_eq!(input, no_sequence);
            }
            _ => panic!("Expected MalformedInput variant"),
        }
    }

    #[test]
    #[rstest]
    fn test_year_too_short() {
        // Test a CVE with a 2 digit year
        let short_year = "CVE-24-56625";
        let result = Cve::from_str(short_year);
        assert!(result.is_err());
        match result.unwrap_err() {
            ParseError::MalformedInput(input) => {
                assert_eq!(input, short_year);
            }
            _ => panic!("Expected MalformedInput variant"),
        }
    }

    #[test]
    #[rstest]
    fn test_sequence_too_short() {
        // Test a CVE with a 3 digit sequence number
        let short_sequence = "CVE-2024-123";
        let result = Cve::from_str(short_sequence);
        assert!(result.is_err());
        match result.unwrap_err() {
            ParseError::MalformedInput(input) => {
                assert_eq!(input, short_sequence);
            }
            _ => panic!("Expected MalformedInput variant"),
        }
    }

    #[test]
    #[rstest]
    fn test_invalid_sequence_characters() {
        // Test a CVE with a non digit character in the sequence number
        let invalid = "CVE-2024-5662a";
        let result = Cve::from_str(invalid);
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
    fn test_jira_ticket() {
        // Test a Jira ticket key given instead of a CVE
        let jira = "RHEL-317768";
        let result = Cve::from_str(jira);
        assert!(result.is_err());
        match result.unwrap_err() {
            ParseError::MalformedInput(input) => {
                assert_eq!(input, jira);
            }
            _ => panic!("Expected MalformedInput variant"),
        }
    }

    #[test]
    #[rstest]
    fn test_non_ascii_prefix() {
        // Test a prefix with a multibyte character, which must not panic when slicing
        let non_ascii = "CVÉ-2024-56625";
        let result = Cve::from_str(non_ascii);
        assert!(result.is_err());
        match result.unwrap_err() {
            ParseError::MalformedInput(input) => {
                assert_eq!(input, non_ascii);
            }
            _ => panic!("Expected MalformedInput variant"),
        }
    }

    #[test]
    #[rstest]
    fn test_header_lines_empty() {
        // Test that no CVEs produce no header lines
        assert_eq!(header_lines(&[]), "");
    }

    #[test]
    #[rstest]
    fn test_header_lines() {
        // Test one "CVE:" line per CVE, in the given order
        let cves = [
            Cve::from_str("CVE-2024-56625").unwrap(),
            Cve::from_str("CVE-2025-38003").unwrap(),
        ];
        assert_eq!(
            header_lines(&cves),
            "CVE: CVE-2024-56625\nCVE: CVE-2025-38003\n"
        );
    }
}
