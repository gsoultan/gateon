// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The certificates listeners present, and the files they are in.

use beerus::Result;
use gateon_proto::v1;

use super::control::Control;
use super::files::{Files, MOST};
use crate::domain::certificate;
use crate::domain::fail::invalid;

/// Where the files go that are sent here, under the data directory.
const DIRECTORY: &str = "certs";
const LONGEST_NAME: usize = 128;

/// A file that was put in place.
#[derive(Clone, Debug)]
pub struct Stored {
    /// What a setting calls it.
    pub path: String,
    /// Whether there was one of its name.
    pub is_replaced: bool,
    /// SHA-256 of what is in it.
    pub fingerprint: String,
}

/// What a file is for, which its content has to bear out.
fn check(name: &str, content: &[u8]) -> Result<()> {
    if content.len() > MOST {
        return Err(invalid("the file is too large for a certificate or a key"));
    }
    match name.rsplit_once('.').map(|(_, end)| end) {
        Some("key") => certificate::key(content).map(drop),
        Some("crt") => certificate::chain(content).map(drop),
        Some("pem") => certificate::chain(content).map(drop).or_else(|e| certificate::key(content).map(drop).map_err(|_| e)),
        _ => Err(invalid("the file has to be a .crt, a .key or a .pem")),
    }
}

impl Control {
    /// Keeps a file that was sent, under the name it came with.
    ///
    /// # Errors
    /// [`Code::INVALID`](beerus::Code::INVALID) for a name that leads
    /// elsewhere, and for a file that is not what its name says.
    pub fn store_certificate(&self, name: &str, content: &[u8]) -> Result<Stored> {
        let is_plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
        if name.len() > LONGEST_NAME || name.starts_with('.') || !name.bytes().all(is_plain) {
            return Err(invalid("the file's name may have letters, digits, dots, hyphens and underscores"));
        }
        check(name, content)?;
        let is_replaced = Files::of(&self.env).keep(DIRECTORY, name, content)?;
        Ok(Stored { path: format!("{DIRECTORY}/{name}"), is_replaced, fingerprint: certificate::fingerprint(content) })
    }

    /// Keeps what was pasted, under a name made of what it is.
    ///
    /// # Errors
    /// [`Code::INVALID`](beerus::Code::INVALID) when it is not what `kind`
    /// says.
    pub fn paste_certificate(&self, content: &str, kind: &str) -> Result<Stored> {
        let content = content.trim();
        let end = match kind {
            "key" => "key",
            "cert" | "ca" => "crt",
            "" => "pem",
            _ => return Err(invalid("type has to be cert, key or ca")),
        };
        let print = certificate::fingerprint(content.as_bytes());
        let print: String = print.chars().take(12).collect();
        let stem =
            certificate::stem(content.as_bytes()).unwrap_or_else(|| if kind.is_empty() { "file" } else { kind }.to_owned());
        self.store_certificate(&format!("{stem}_{print}.{end}"), format!("{content}\n").as_bytes())
    }

    /// Loads one as a listener would, and says what is wrong with it.
    ///
    /// # Errors
    /// Why a listener could not present it.
    pub(super) fn try_certificate(&self, one: &v1::Certificate) -> Result<v1::CertificateValidation> {
        let files = Files::of(&self.env);
        let (certificates, key) = (files.read("cert_file", &one.cert_file)?, files.read("key_file", &one.key_file)?);
        let pair = certificate::pair(&certificates, &key)?;
        let authority = match one.ca_file.as_str() {
            "" => None,
            name => Some(files.read("ca_file", name)?),
        };
        certificate::judge(&pair, authority.as_deref())
    }

    /// What is in the file a certificate is in.
    pub(super) fn certificate_file(&self, one: &v1::Certificate) -> Result<Vec<u8>> {
        Files::of(&self.env).read("cert_file", &one.cert_file)
    }

    /// Says of each certificate whether it can be presented.
    pub fn validated(&self, mut certificates: Vec<v1::Certificate>) -> Vec<v1::Certificate> {
        for one in &mut certificates {
            one.validation = Some(self.try_certificate(one).unwrap_or_else(|e| v1::CertificateValidation {
                valid: false,
                warnings: vec![format!("This certificate cannot be presented: {}.", e.message)],
                ..v1::CertificateValidation::default()
            }));
        }
        certificates
    }
}
