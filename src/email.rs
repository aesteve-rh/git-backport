use core::fmt;
use std::{
    fs::{self, File},
    io::Write as _,
    path::{Path, PathBuf},
    process::Command,
    str::FromStr,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE};
use jiff::{Zoned, fmt::rfc2822};
use mail_parser::{Message, MessageParser};
use thiserror::Error;
use tracing::debug;
use url::Url;

use crate::{
    BackportError,
    cve::{self, Cve},
    rfc5322::{MessageId, ParseMessageError},
};

/// A newtype wrapper around `url::Url` that can represent either a message ID
/// (expanded to lore.kernel.org/r/message-id format) or a URL to a message
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PatchSource {
    Url(Url),
    MessageId(MessageId),
}

impl fmt::Display for PatchSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PatchSource::Url(url) => f.write_str(url.as_str()),
            PatchSource::MessageId(msgid) => f.write_str(msgid.as_ref()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Patch {
    source: PatchSource,
    path: Option<PathBuf>,
}

impl Patch {
    pub(crate) fn to_url(&self) -> Url {
        match &self.source {
            PatchSource::Url(url) => url.clone(),
            PatchSource::MessageId(msgid) => {
                Url::parse(&format!("https://lore.kernel.org/r/{}", msgid.as_ref())).unwrap()
            }
        }
    }

    pub(crate) fn fetch(mut self, output_dir: &Path) -> Result<Self, BackportError> {
        match &self.source {
            PatchSource::Url(_) => {
                unimplemented!()
            }
            PatchSource::MessageId(msgid) => {
                let mbox_name = format!("{}.patch", msgid.as_ref());

                let output = Command::new("b4")
                    .args([
                        "mbox",
                        "--single-message",
                        "--outdir",
                        output_dir.to_str().unwrap(),
                        "--mbox-name",
                        &mbox_name,
                        msgid.as_ref(),
                    ])
                    .output()
                    .map_err(|e| {
                        BackportError::CommandFailed(format!("Failed to execute b4: {}", e))
                    })?;

                if !output.status.success() {
                    return Err(BackportError::CommandFailed(format!(
                        "Failed to execute b4: {}",
                        String::from_utf8_lossy(&output.stderr)
                    )));
                }

                self.path = Some(output_dir.join(mbox_name));
                Ok(self)
            }
        }
    }

    pub(crate) fn source(&self) -> &PatchSource {
        &self.source
    }
}

impl fmt::Display for Patch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.to_url().as_str())
    }
}

/// Error types for parsing patch
#[derive(Debug, Error, PartialEq)]
pub(crate) enum ParsePatchError {
    #[error("Input is empty")]
    Empty,

    #[error("Syntax error: {reason}")]
    SyntaxError { reason: String },
}

impl From<ParseMessageError> for ParsePatchError {
    fn from(error: ParseMessageError) -> Self {
        match error {
            ParseMessageError::Empty => ParsePatchError::Empty,
            e => ParsePatchError::SyntaxError {
                reason: format!("Message ID: {}", e),
            },
        }
    }
}

impl FromStr for Patch {
    type Err = ParsePatchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // First, try to parse as a URL
        if let Ok(url) = Url::parse(s) {
            return Ok(Patch {
                source: PatchSource::Url(url),
                path: None,
            });
        }

        // If the URL is not valid, parse the message ID using RFC 5322 compliant parser
        Ok(Patch {
            source: PatchSource::MessageId(MessageId::from_str(s)?),
            path: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_message_id_validation() {
        // Valid message IDs
        assert!(Patch::from_str("<test@example.com>").is_ok());
        assert!(Patch::from_str("test@example.com").is_ok());
        assert!(Patch::from_str("<user.name@example.com>").is_ok());

        // Should fail with invalid message IDs
        assert!(Patch::from_str("not-an-email").is_err());
        assert!(Patch::from_str("").is_err());
    }

    #[test]
    fn test_url_parsing() {
        assert_eq!(
            Patch {
                source: PatchSource::Url(
                    Url::parse("https://lore.kernel.org/r/test@example.com").unwrap()
                ),
                path: None
            },
            Patch::from_str("https://lore.kernel.org/r/test@example.com").unwrap()
        );
    }

    #[test]
    fn test_message_id_expansion() {
        assert_eq!(
            Patch {
                source: PatchSource::MessageId(MessageId::from_str("<test@example.com>").unwrap()),
                path: None
            },
            Patch::from_str("<test@example.com>").unwrap()
        );
    }
}

#[derive(Debug, Clone, PartialEq)]
struct PatchEmail<'a>(Message<'a>);

impl<'a> PatchEmail<'a> {
    fn from_str(s: &'a str) -> Result<PatchEmail<'a>, ParsePatchError> {
        Ok(PatchEmail(MessageParser::default().parse(s).ok_or(
            ParsePatchError::SyntaxError {
                reason: "Failed to parse email".to_string(),
            },
        )?))
    }

    fn author(&self) -> Option<String> {
        let author = self.0.from().unwrap().last()?;

        let name = author.name().unwrap_or("");
        let email = author.address()?;

        Some(format!("{} <{}>", name, email))
    }

    fn date(&self) -> Option<Zoned> {
        Some(rfc2822::parse(&self.0.date()?.to_rfc822()).expect("Failed to parse date"))
    }

    fn subject(&self) -> String {
        self.0.subject().expect("Failed to get subject").to_string()
    }

    fn subject_without_prefix(&self) -> String {
        let subject = self.subject();

        if let Some((_, subject)) = subject.rsplit_once(']') {
            subject.trim().to_string()
        } else {
            subject
        }
    }

    fn content(&self) -> String {
        self.0.body_text(0).unwrap().to_string()
    }

    fn content_split(&self) -> Vec<String> {
        let mut chunks = Vec::new();
        let mut current_chunk = String::new();

        for line in self.content().lines() {
            if line == "---" {
                chunks.push(current_chunk);
                current_chunk = String::new();
                continue;
            }

            current_chunk.push_str(line);
            current_chunk.push('\n');
        }

        if !current_chunk.is_empty() {
            chunks.push(current_chunk);
        }

        chunks
    }

    fn patch_message(&self) -> String {
        let mut chunks = self.content_split();
        assert!(
            chunks.len() >= 2,
            "Patch message must have at least 2 chunks"
        );

        chunks.remove(0)
    }

    fn patch_content(&self) -> String {
        let mut chunks = self.content_split();
        assert!(
            chunks.len() >= 2,
            "Patch message must have at least 2 chunks"
        );

        chunks.pop().unwrap()
    }
}

pub(crate) fn prepare_patch(
    dir: &Path,
    jira: &Url,
    cves: &[Cve],
    source: Patch,
) -> Result<PathBuf, BackportError> {
    let patch = source.fetch(dir)?;
    let patch_content = fs::read_to_string(patch.path.as_ref().unwrap())
        .map_err(|e| BackportError::CommandFailed(format!("Failed to read patch file: {}", e)))?;
    let parsed_patch = PatchEmail::from_str(&patch_content).unwrap();

    let author = Command::new("git")
        .args(["config", "user.name"])
        .output()
        .map_err(|e| {
            BackportError::CommandFailed(format!("Failed to execute git config user.name: {}", e))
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
            BackportError::CommandFailed(format!("Failed to execute git config user.email: {}", e))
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

    let mail_author = parsed_patch.author().expect("Failed to get author");
    let mail_date = parsed_patch
        .date()
        .expect("Failed to get date")
        .strftime("%F %T %z");
    let mail_title = parsed_patch.subject_without_prefix();
    let message = parsed_patch
        .patch_message()
        .lines()
        .map(|l| format!("    {}", l))
        .collect::<Vec<_>>()
        .join("\n");
    let content = parsed_patch.patch_content();
    let cve_lines = cve::header_lines(cves);

    let message = format!(
        "\
From git-backport Thu Jan  1 00:00:00 1970
From: {author} <{email}>
Date: {date}
Subject: [PATCH] {mail_title}

JIRA: {jira}
{cve_lines}Upstream Status: Posted {}

Author: {mail_author}
Date:   {mail_date}
    
    {mail_title}

{message}

Signed-off-by: {author} <{email}>
---
{content}\
",
        patch.to_url(),
    );

    let url_base64 = URL_SAFE.encode(patch.to_url().as_str().as_bytes());
    let patch_file_path = dir.join(format!("{}.patch", url_base64));

    debug!("Prepared patch: {}", patch_file_path.display());

    let mut patch_file = File::create(&patch_file_path).expect("Failed to create patch file");
    patch_file
        .write_all(message.as_bytes())
        .expect("Failed to write message to patch file");

    Ok(patch_file_path)
}
