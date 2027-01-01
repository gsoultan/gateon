// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The secrets in the configuration: written as a reference to where they
//! are, or encrypted, or as they are when no key was given.

use aws_lc_rs::digest::{SHA256, digest};
use beerus::{Code, Error, Result};
use gateon_proto::v1::GlobalConfig;

use crate::domain::fail::invalid;
use crate::domain::secret::Seal;

/// Every secret of `global.json` that is set, by its place in the file.
fn secrets(config: &mut GlobalConfig) -> Vec<(&'static str, &mut String)> {
    let mut all = Vec::new();
    if let Some(auth) = &mut config.auth {
        all.push(("auth.paseto_secret", &mut auth.paseto_secret));
        all.push(("auth.database_url", &mut auth.database_url));
        if let Some(database) = &mut auth.database_config {
            all.push(("auth.database_config.password", &mut database.password));
        }
    }
    if let Some(geoip) = &mut config.geoip {
        all.push(("geoip.maxmind_license_key", &mut geoip.maxmind_license_key));
    }
    if let Some(audit) = &mut config.audit {
        all.push(("audit.signature_key", &mut audit.signature_key));
    }
    if let Some(cloudflare) = &mut config.cloudflare {
        all.push(("cloudflare.api_token", &mut cloudflare.api_token));
    }
    if let Some(pow) = config.security_advanced.as_mut().and_then(|s| s.pow.as_mut()) {
        all.push(("security_advanced.pow.secret", &mut pow.secret));
    }
    all.retain(|(_, value)| !value.is_empty());
    all
}

/// The secrets that were references, so that saving writes the reference
/// back and not what it stood for.
#[derive(Clone, Debug, Default)]
pub struct References(Vec<Reference>);

#[derive(Clone, Debug)]
struct Reference {
    place: &'static str,
    text: String,
    value: String,
}

/// Opens and closes the file's secrets.
#[derive(Debug, Default)]
pub struct Vault(Option<Seal>);

impl Vault {
    /// A vault under the operator's key, if there is one.
    ///
    /// # Errors
    /// When the cipher refuses it.
    pub fn new(key: Option<&str>) -> Result<Self> {
        let Some(key) = key else { return Ok(Self(None)) };
        let mut derived = [0; 32];
        derived.iter_mut().zip(digest(&SHA256, key.as_bytes()).as_ref()).for_each(|(d, s)| *d = *s);
        Seal::new(&derived).map(|seal| Self(Some(seal)))
    }

    /// Puts each secret's value in its place.
    ///
    /// # Errors
    /// Which one cannot be read. A gateway that started without it would be
    /// running on another configuration than the one it was given.
    pub fn open(&self, config: &mut GlobalConfig, var: &dyn Fn(&str) -> Option<String>) -> Result<References> {
        let mut references = Vec::new();
        for (place, value) in secrets(config) {
            let opened = self.resolve(value, var).map_err(|e| invalid(format!("{place}: {}", e.message)))?;
            if value.starts_with('$') && opened != *value {
                references.push(Reference { place, text: value.clone(), value: opened.clone() });
            }
            *value = opened;
        }
        Ok(References(references))
    }

    fn resolve(&self, text: &str, var: &dyn Fn(&str) -> Option<String>) -> Result<String> {
        if let Some(name) = text.strip_prefix("$env:") {
            return var(name).ok_or_else(|| invalid(format!("the environment variable {name} is not set")));
        }
        if text.starts_with("$vault:") || text.starts_with("$aws-sm:") {
            return Err(invalid("this gateway reads secrets from the environment ($env:NAME) and not yet from Vault or AWS"));
        }
        if !text.starts_with("enc:") {
            return Ok(text.to_owned());
        }
        let seal = self.0.as_ref().ok_or_else(|| invalid("it is encrypted, and GATEON_ENCRYPTION_KEY is not set"))?;
        seal.open(text).map_err(|_| invalid("it does not decrypt: is GATEON_ENCRYPTION_KEY the key it was written with?"))
    }

    /// Makes `config` what is written to the file.
    ///
    /// # Errors
    /// When a secret cannot be encrypted.
    pub fn close(&self, config: &mut GlobalConfig, references: &References) -> Result<()> {
        for (place, value) in secrets(config) {
            if let Some(held) = references.0.iter().find(|r| r.place == place && r.value == *value) {
                value.clone_from(&held.text);
            } else if let Some(seal) = &self.0 {
                *value = seal.close(value).map_err(|e| Error::new(Code::INTERNAL, e.message))?;
            }
        }
        Ok(())
    }
}

impl References {
    /// Whether the session key is the environment's. Setup keeps it then.
    pub fn has_session_key(&self) -> bool {
        self.0.iter().any(|r| r.place == "auth.paseto_secret")
    }
}
