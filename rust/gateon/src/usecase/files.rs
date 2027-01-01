// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The certificate files settings name, and those the gateway keeps.

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use beerus::Result;
use gateon_proto::v1::TlsClientConfig;

use crate::config::Env;
use crate::domain::certificate::{self, built_in};
use crate::domain::fail::invalid;
use crate::domain::secret;

/// The largest. A chain is a few kilobytes, a full revocation list one of
/// ten thousand entries.
pub const MOST: usize = 1024 * 1024;

/// Where they are.
#[derive(Clone, Copy, Debug)]
pub struct Files<'a> {
    data: &'a Path,
    beside: &'a Path,
}

impl<'a> Files<'a> {
    /// Those of a gateway started in `env`.
    pub fn of(env: &'a Env) -> Self {
        Self { data: &env.data_dir, beside: env.files.global.parent().unwrap_or(Path::new(".")) }
    }

    /// The file a setting names: in the data directory, where the ones sent
    /// here are, beside the configuration, or where the gateway was started.
    pub fn find(&self, name: &str) -> PathBuf {
        let found = [self.data, self.beside].into_iter().map(|dir| dir.join(name)).find(|path| path.exists());
        found.unwrap_or_else(|| PathBuf::from(name))
    }

    /// What is in the file `name`, which the setting `what` names.
    ///
    /// # Errors
    /// Why it cannot be had.
    pub fn read(&self, what: &str, name: &str) -> Result<Vec<u8>> {
        if name.is_empty() {
            return Err(invalid(format!("{what} names no file")));
        }
        if let Some(pem) = built_in(name)? {
            return Ok(pem.to_vec());
        }
        let about = |e: std::io::Error| {
            let why = if e.kind() == ErrorKind::NotFound { "there is no such file".into() } else { e.to_string() };
            invalid(format!("{what} {name}: {why}"))
        };
        let path = self.find(name);
        let size = fs::metadata(&path).map_err(about)?;
        if !size.is_file() || size.len() > MOST as u64 {
            return Err(invalid(format!("{what} {name}: it is no certificate file")));
        }
        fs::read(path).map_err(about)
    }

    /// Writes a file that only the gateway's own account reads, whole or not
    /// at all: a listener may be presenting the one it replaces. `dir` is
    /// under the data directory. Answers whether there was one.
    ///
    /// # Errors
    /// When it cannot be written.
    pub fn keep(&self, dir: &str, name: &str, content: &[u8]) -> Result<bool> {
        let dir = self.data.join(dir);
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        let path = dir.join(name);
        let partial = dir.join(format!(".{}.partial", secret::identifier()?));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let is_replaced = path.exists();
        let done = options
            .open(&partial)
            .and_then(|mut file| file.write_all(content).and_then(|()| file.sync_all()))
            .and_then(|()| fs::rename(&partial, &path));
        done.inspect_err(|_| {
            let _ = fs::remove_file(&partial);
        })?;
        Ok(is_replaced)
    }

    /// Loads what a backend is shown and checked against, as a connection to
    /// it would.
    ///
    /// # Errors
    /// Which of the files will not do, and why.
    pub fn try_backend_tls(&self, tls: &TlsClientConfig) -> Result<()> {
        let pair = |whose: &str, certificate: &str, key: &str| {
            if certificate.is_empty() && key.is_empty() {
                return Ok(());
            }
            let about = |e: beerus::Error| invalid(format!("backend TLS: {whose} {certificate}: {}", e.message));
            let (chain, key) = (self.read("cert_file", certificate)?, self.read("key_file", key)?);
            certificate::pair(&chain, &key).map(drop).map_err(about)
        };
        pair("the client certificate", &tls.cert_file, &tls.key_file)?;
        for identity in &tls.cert_identities {
            pair("the client identity", &identity.cert_file, &identity.key_file)?;
        }
        let about = |file: &str, e: &beerus::Error| invalid(format!("backend TLS: {file}: {}", e.message));
        if !tls.ca_file.is_empty() {
            certificate::chain(&self.read("ca_file", &tls.ca_file)?).map_err(|e| about(&tls.ca_file, &e))?;
        }
        if !tls.crl_file.is_empty() {
            certificate::revocations(&self.read("crl_file", &tls.crl_file)?).map_err(|e| about(&tls.crl_file, &e))?;
        }
        Ok(())
    }
}
