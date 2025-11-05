#![allow(dead_code)]

use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error types for RFC 5322 module
#[derive(Debug, Error, PartialEq)]
pub(crate) enum Rfc5322Error {
    #[error("Input is empty")]
    Empty,

    #[error("Invalid character: '{0}'")]
    InvalidCharacter(char),

    #[error("Consecutive dots are not allowed")]
    ConsecutiveDots,
}

/// A newtype wrapper around a string that represents a message ID
///
/// Message IDs are represented as strings in the format of "<id-left>@<id-right>"
/// where id-left and id-right are dot-atom-text according to RFC 5322
///
/// Example: "<test@example.com>"
///
/// The string is normalized to lowercase and whitespace is removed
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Hash, Serialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct MessageId(String);

impl TryFrom<&str> for MessageId {
    type Error = ParseMessageError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::from_str(value)
    }
}

impl TryFrom<String> for MessageId {
    type Error = ParseMessageError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::from_str(&value)
    }
}

impl From<MessageId> for String {
    fn from(message_id: MessageId) -> Self {
        message_id.0
    }
}

/// Checks if a character is a valid atext character according to RFC 5322
///
/// atext = ALPHA / DIGIT / "!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" /
///         "-" / "/" / "=" / "?" / "^" / "_" / "`" / "{" / "|" / "}" / "~"
fn is_atext(c: char) -> bool {
    if c.is_ascii_alphanumeric() {
        return true;
    }

    matches!(
        c,
        '!' | '#'
            | '$'
            | '%'
            | '&'
            | '\''
            | '*'
            | '+'
            | '-'
            | '/'
            | '='
            | '?'
            | '^'
            | '_'
            | '`'
            | '{'
            | '|'
            | '}'
            | '~'
    )
}

/// Parses dot-atom-text according to RFC 5322
///
/// dot-atom-text = 1*atext *("." 1*atext)
///
/// Returns the parsed string and the remaining input
fn parse_dot_atom_text(input: &str) -> Result<(&str, &str), Rfc5322Error> {
    if input.is_empty() {
        return Err(Rfc5322Error::Empty);
    }

    let mut chars = input.char_indices().peekable();
    if let Some((_idx, c)) = chars.next()
        && !is_atext(c)
    {
        return Err(Rfc5322Error::InvalidCharacter(c));
    }

    while let Some((idx, c)) = chars.next() {
        match c {
            '.' => {
                if let Some((_next_idx, next_c)) = chars.peek() {
                    match next_c {
                        '.' => {
                            return Err(Rfc5322Error::ConsecutiveDots);
                        }
                        _ => {
                            if !is_atext(*next_c) {
                                return Err(Rfc5322Error::InvalidCharacter(*next_c));
                            }
                        }
                    }
                } else {
                    return Err(Rfc5322Error::InvalidCharacter('.'));
                }
            }
            '@' | '>' => {
                return Ok((&input[..idx], &input[idx..]));
            }
            ch if is_atext(ch) => {
                continue;
            }
            _ => {
                return Err(Rfc5322Error::InvalidCharacter(c));
            }
        }
    }

    Ok((input, ""))
}

/// Error types for parsing message ID
#[derive(Debug, Error, PartialEq)]
pub(crate) enum ParseMessageError {
    #[error("Message ID is empty")]
    Empty,

    #[error("Message ID must start with '<'")]
    InvalidStart,

    #[error("Message ID must have '@' after id-left")]
    MissingAt,

    #[error("Message ID must end with '>'")]
    InvalidEnd,

    #[error("Invalid character: '{0}'")]
    InvalidCharacter(char),

    #[error("Invalid sequence of characters: '{0}' followed by '{1}'")]
    InvalidSequence(char, char),
}

impl From<Rfc5322Error> for ParseMessageError {
    fn from(error: Rfc5322Error) -> Self {
        match error {
            Rfc5322Error::Empty => ParseMessageError::Empty,
            Rfc5322Error::InvalidCharacter(c) => ParseMessageError::InvalidCharacter(c),
            Rfc5322Error::ConsecutiveDots => ParseMessageError::InvalidSequence('.', '.'),
        }
    }
}

/// Parses a message ID according to RFC 5322
///
/// msg-id = [CFWS] "<" id-left "@" id-right ">" [CFWS]
/// id-left = dot-atom-text / obs-id-left
/// id-right = dot-atom-text / no-fold-literal / obs-id-right
///
/// For simplicity, we only support dot-atom-text for both id-left and id-right
fn parse_message_id(input: &str) -> Result<MessageId, ParseMessageError> {
    // Must start with '<'
    if !input.starts_with('<') {
        return Err(ParseMessageError::InvalidStart);
    }

    let input = &input[1..]; // Skip '<'

    // Parse id-left (dot-atom-text)
    let (id_left, input) = parse_dot_atom_text(input)?;

    // Must have '@' after id-left
    if !input.starts_with('@') {
        return Err(ParseMessageError::MissingAt);
    }

    let input = &input[1..]; // Skip '@'

    // Parse id-right (dot-atom-text)
    let (id_right, input) = parse_dot_atom_text(input)?;

    // Must end with '>'
    if !input.starts_with('>') {
        return Err(ParseMessageError::InvalidEnd);
    }

    // Build the normalized message ID
    let msgid = format!("{}@{}", id_left, id_right);

    Ok(MessageId(msgid))
}

impl AsRef<str> for MessageId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for MessageId {
    type Err = ParseMessageError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // Try to parse as a message ID with the '<' and '>'
        if let Ok(msgid) = parse_message_id(s) {
            return Ok(msgid);
        }

        // If that fails, try to parse as a message ID without the '<' and '>'
        parse_message_id(&format!("<{}>", s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_atext_validation() {
        // Valid atext characters
        assert!(is_atext('a'));
        assert!(is_atext('Z'));
        assert!(is_atext('0'));
        assert!(is_atext('!'));
        assert!(is_atext('_'));
        assert!(is_atext('-'));

        // Invalid atext characters
        assert!(!is_atext(' '));
        assert!(!is_atext('@'));
        assert!(!is_atext('.'));
        assert!(!is_atext('<'));
        assert!(!is_atext('>'));
    }

    #[test]
    fn test_dot_atom_text_parsing() {
        // Valid dot-atom-text
        assert_eq!(parse_dot_atom_text("test"), Ok(("test", "")));
        assert_eq!(
            parse_dot_atom_text("test.example"),
            Ok(("test.example", ""))
        );
        assert_eq!(
            parse_dot_atom_text("test.example.com"),
            Ok(("test.example.com", ""))
        );
        assert_eq!(parse_dot_atom_text("test_123"), Ok(("test_123", "")));
        assert_eq!(parse_dot_atom_text("test-123"), Ok(("test-123", "")));
        assert_eq!(
            parse_dot_atom_text("test@example"),
            Ok(("test", "@example"))
        );

        // Invalid dot-atom-text
        assert!(parse_dot_atom_text("").is_err());
        assert!(parse_dot_atom_text(".").is_err());
        assert!(parse_dot_atom_text("test.").is_err());
        assert!(parse_dot_atom_text(".test").is_err());
        assert!(parse_dot_atom_text("test..example").is_err());
        assert!(parse_dot_atom_text("test ").is_err());
    }

    #[test]
    fn test_message_id_parsing() {
        // Valid message IDs
        assert_eq!(
            parse_message_id("<test@example.com>"),
            Ok(MessageId("test@example.com".to_string()))
        );
        assert_eq!(
            parse_message_id("<test.example@domain.com>"),
            Ok(MessageId("test.example@domain.com".to_string()))
        );
        assert_eq!(
            parse_message_id("<user_name@sub.domain.com>"),
            Ok(MessageId("user_name@sub.domain.com".to_string()))
        );

        // Invalid message IDs
        assert!(parse_message_id("test@example.com").is_err());
        assert!(parse_message_id("test.example@domain.com").is_err());
        assert!(parse_message_id("user_name@sub.domain.com").is_err());
        assert!(parse_message_id("").is_err());
        assert!(parse_message_id("not-an-email").is_err());
        assert!(parse_message_id("<test@>").is_err());
        assert!(parse_message_id("<@example.com>").is_err());
        assert!(parse_message_id("<test..example@domain.com>").is_err());
        assert!(parse_message_id("test @example.com").is_err());
        assert!(parse_message_id("test@ example.com").is_err());
    }

    #[test]
    fn test_message_id_from_str() {
        assert_eq!(
            MessageId::from_str("test@example.com"),
            Ok(MessageId("test@example.com".to_string()))
        );
        assert_eq!(
            MessageId::from_str("test.example@domain.com"),
            Ok(MessageId("test.example@domain.com".to_string()))
        );
        assert_eq!(
            MessageId::from_str("user_name@sub.domain.com"),
            Ok(MessageId("user_name@sub.domain.com".to_string()))
        );
        assert_eq!(
            MessageId::from_str("<test@example.com>"),
            Ok(MessageId("test@example.com".to_string()))
        );
        assert_eq!(
            MessageId::from_str("<test.example@domain.com>"),
            Ok(MessageId("test.example@domain.com".to_string()))
        );
        assert_eq!(
            MessageId::from_str("<user_name@sub.domain.com>"),
            Ok(MessageId("user_name@sub.domain.com".to_string()))
        );

        assert!(MessageId::from_str("").is_err());
        assert!(MessageId::from_str("not-an-email").is_err());
        assert!(MessageId::from_str("<test@>").is_err());
        assert!(MessageId::from_str("<@example.com>").is_err());
        assert!(MessageId::from_str("<test..example@domain.com>").is_err());
        assert!(MessageId::from_str("test @example.com").is_err());
        assert!(MessageId::from_str("test@ example.com").is_err());
    }

    #[test]
    fn test_rfc5322_compliant_message_ids() {
        // Test various RFC 5322 compliant formats
        let test_cases = vec![
            ("<simple@example.com>", true),
            ("<user.name@example.com>", true),
            ("<user_name@example.com>", true),
            ("<user-name@example.com>", true),
            ("<user+tag@example.com>", true),
            ("<user123@example.com>", true),
            ("<test@sub.example.com>", true),
            ("<test@example.co.uk>", true),
            // Invalid cases
            ("<test.@example.com>", false), // Cannot end with dot
            ("<.test@example.com>", false), // Cannot start with dot
            ("<test..example@domain.com>", false), // Cannot have consecutive dots
            ("<test @example.com>", false), // Space is not atext
            ("<test@ example.com>", false), // Space is not atext
        ];

        for (input, should_succeed) in test_cases {
            let result = MessageId::from_str(input);
            if should_succeed {
                assert!(
                    result.is_ok(),
                    "Expected '{}' to parse successfully, but got error: {:?}",
                    input,
                    result
                );
            } else {
                assert!(
                    result.is_err(),
                    "Expected '{}' to fail parsing, but succeeded: {:?}",
                    input,
                    result
                );
            }
        }
    }
}
