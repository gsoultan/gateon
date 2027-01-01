// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whether a file may be uploaded.

use self::kind::{Class, Kind};
use self::signature::Signatures;
use super::multipart::{Part, boundary, parts};
use super::policy::Uploads;

mod kind;
pub mod signature;

/// Why an upload is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// It is no form, or none that everybody reads in the same way.
    Malformed(&'static str),
    /// A file is too large.
    TooLarge,
    /// A file is of a kind that is not allowed, or is not what it says.
    Policy(&'static str),
    /// A file is malware.
    Malware(String),
}

/// Whether the lists allow a file.
fn is_allowed(how: &Uploads, kind: &Kind, names: &[String], said: &str) -> bool {
    let named: Vec<&str> = names.iter().filter_map(|name| kind::named(name)).collect();
    let is = |list: &[String], what: &str| list.iter().any(|of| of == what);
    let is_never = kind.names.iter().chain(&named).any(|name| is(&how.never, name)) || is(&how.never, said);
    if is_never || how.only.is_empty() {
        return !is_never;
    }
    if kind.class != Class::Text {
        return kind.names.iter().any(|name| is(&how.only, name));
    }
    // What is in a text does not say what it is for; its name does, or else
    // the client.
    let for_all: &[&str] = &[if said.is_empty() { "text/plain" } else { said }];
    let wanted = if named.is_empty() { for_all } else { &named };
    let is_plain = is(&how.only, "text/plain") && kind.names.contains(&"text/plain");
    let is_one = |name: &&str| {
        kind::is_textual(name) && is(&how.only, name)
            || kind.names.contains(name) && kind.names.iter().any(|name| is(&how.only, name))
    };
    wanted.iter().all(|name| is_one(name) || is_plain && (kind::is_passive(name) || *name == "application/octet-stream"))
}

fn judge(how: &Uploads, signatures: Option<&Signatures>, names: &[String], part: &Part<'_>) -> Result<(), Refusal> {
    if how.largest.is_some_and(|most| part.body.len() as u64 > most) {
        return Err(Refusal::TooLarge);
    }
    if part.body.is_empty() && names.iter().all(String::is_empty) {
        // A form whose file nobody chose.
        return Ok(());
    }
    let kind = kind::of(part.body);
    if !is_allowed(how, &kind, names, &part.kind()) {
        return Err(Refusal::Policy("File type not allowed"));
    }
    if matches!(kind.class, Class::Program | Class::Page) && names.iter().any(|name| kind::is_shown(name)) {
        return Err(Refusal::Policy("File extension mismatch"));
    }
    if matches!(kind.class, Class::Shown | Class::Text | Class::Page) && kind::has_program(part.body) {
        return Err(Refusal::Policy("Embedded executable content detected"));
    }
    let found = how.signatures.zip(signatures).map(|(least, all)| all.of(part.body, least)).unwrap_or_default();
    if found.is_empty() { Ok(()) } else { Err(Refusal::Malware(format!("Malicious content detected: {}", found.join(", ")))) }
}

/// Judges every file of a form, and says where the files are in `body`.
///
/// # Errors
/// Why it is refused.
pub fn files(
    how: &Uploads,
    signatures: Option<&Signatures>,
    kind: &str,
    body: &[u8],
) -> Result<Vec<std::ops::Range<usize>>, Refusal> {
    let malformed = || Refusal::Malformed("Malformed multipart body");
    let boundary = boundary(kind).ok_or_else(malformed)?;
    let all = parts(body, &boundary).ok_or_else(malformed)?;
    let mut files = Vec::new();
    for part in &all {
        if part.is_opaque() {
            return Err(Refusal::Malformed("Unsupported multipart part encoding"));
        }
        let Some(names) = part.files() else { continue };
        if names.is_empty() {
            return Err(malformed());
        }
        judge(how, signatures, &names, part)?;
        files.push(part.at(body));
    }
    Ok(files)
}

#[cfg(test)]
mod tests;
