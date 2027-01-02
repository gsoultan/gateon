// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The beginning of a body, as a trace may keep it.

use super::redact;

/// The most that is kept of a body, in bytes, whatever the settings say: a
/// whole login form or an error many times over.
pub const MOST: usize = 64 * 1024;

/// What a body begins with, and how long it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    most: usize,
    /// How much of the body has come past.
    pub size: u64,
    /// The beginning of it.
    pub text: Vec<u8>,
}

impl Sample {
    /// One that keeps `most` bytes.
    pub fn new(most: usize) -> Self {
        Self { most, ..Self::default() }
    }

    /// This comes next.
    pub fn add(&mut self, piece: &[u8]) {
        self.size = self.size.saturating_add(piece.len() as u64);
        let room = self.most.saturating_sub(self.text.len());
        self.text.extend_from_slice(piece.get(..room.min(piece.len())).unwrap_or_default());
    }
}

/// How much the settings have kept of a body, when they have any kept.
pub fn most(is_on: bool, asked: i32) -> Option<usize> {
    is_on.then(|| usize::try_from(asked).ok().filter(|most| *most > 0).map_or(MOST, |most| most.min(MOST)))
}

/// The bodies of a form's parts that are named like a credential, hidden.
fn without_parts(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((head, body)) = rest.split_once("\n\r\n") {
        out.push_str(head);
        out.push_str("\n\r\n");
        let about = head.rsplit_once("\n--").map_or(head, |(_, about)| about);
        let about = about.to_ascii_lowercase();
        let is_secret = about.contains("content-disposition:")
            && about.split("name=").skip(1).any(|name| {
                redact::is_credential(name.split([';', '\r', '\n']).next().unwrap_or_default().trim_matches(['"', '\'', ' ']))
            });
        let end = body.find("\r\n--").unwrap_or(body.len());
        let (part, after) = body.split_at_checked(end).unwrap_or((body, ""));
        out.push_str(if is_secret && !part.is_empty() { redact::MASK } else { part });
        rest = after;
    }
    out.push_str(rest);
    out
}

/// A body of `size` bytes that begins so, without what may be a credential.
/// What is no text cannot be looked through, so of that only the size is
/// told: it may be packed, or a file.
pub fn told(begins: &[u8], size: u64) -> String {
    let is_cut = begins.len() as u64 != size;
    let text = match std::str::from_utf8(begins) {
        Ok(text) => Some(text),
        // The cut may be within a character.
        Err(e) if is_cut && e.error_len().is_none() => {
            begins.get(..e.valid_up_to()).and_then(|whole| std::str::from_utf8(whole).ok())
        }
        Err(_) => None,
    };
    let is_text = |text: &&str| !text.chars().any(|c| c.is_ascii_control() && !matches!(c, '\t' | '\n' | '\r'));
    let Some(text) = text.filter(is_text) else { return format!("[{size} bytes that are no text]") };
    let text = redact::text(&without_parts(text)).into_owned();
    if is_cut { text + "\n[truncated]" } else { text }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(text: &str) -> String {
        told(text.as_bytes(), text.len() as u64)
    }

    #[test]
    fn a_body_is_told_of_without_its_credentials() {
        for text in [
            "{\"user\":\"kept\",\"password\":\"s3cr3t\"}",
            "{\"user\":\"kept\",\"password\":\"s3cr3t",
            "{\"user\":\"kept\",\n\"api_key\": {\n  \"a\": \"}\\\"\",\n  \"b\": [\"s3cr3t\"]\n}}",
            "{\"user\":\"kept\",\n\"api_key\": [\n  \"s3cr3t\"",
            "user=kept&password=s3cr3t&b=1",
            "--x\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nkept\r\n--x\r\nContent-Disposition: form-data; \
             name=\"password\"\r\nContent-Type: text/plain\r\n\r\ns3cr3t\r\nmore s3cr3t\r\n--x--",
            "--x\r\nContent-Disposition: form-data; name=\"kept\"\r\n\r\na\r\n--x\r\nContent-Disposition: form-data; \
             name=token\r\n\r\ns3cr3t",
        ] {
            let said = all(text);
            assert!(said.contains("kept") && said.contains(redact::MASK) && !said.contains("s3cr3t"), "{said}");
        }
        let form = "--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n--x\r\n\r\n\r\n--x--";
        assert_eq!(all(form), form);
        let after = all("{\"token\": {\"a\": 1}, \"b\": \"kept\"}");
        assert!(after.ends_with(", \"b\": \"kept\"}") && !after.contains("\"a\""), "{after}");
    }

    #[test]
    fn what_is_no_text_is_not_told() {
        assert_eq!((all(""), all("a\tb\r\nü")), (String::new(), "a\tb\r\nü".to_owned()));
        for bytes in [&b"\x1f\x8b\x08"[..], b"a\0b", b"a\xffb", "aü".as_bytes().get(..2).unwrap_or_default()] {
            assert_eq!(told(bytes, bytes.len() as u64), format!("[{} bytes that are no text]", bytes.len()));
        }
    }

    #[test]
    fn only_the_beginning_is_kept() {
        let mut sample = Sample::new(5);
        for piece in ["abc", "dü", "ef"] {
            sample.add(piece.as_bytes());
        }
        assert_eq!((sample.size, sample.text.len()), (8, 5));
        assert_eq!(told(&sample.text, sample.size), "abcd\n[truncated]");
        assert_eq!([most(false, 9), most(true, 9), most(true, 0), most(true, i32::MAX)], [None, Some(9), Some(MOST), Some(MOST)]);
    }
}
