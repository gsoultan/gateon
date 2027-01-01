// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! `global.json`: the settings of the gateway as a whole.

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};

use beerus::{Error, Result};
use data_encoding::HEXLOWER;
use gateon_proto::v1;
use kinetio_http::json::Parser;
use kinetio_http::protobuf::Message;

use super::sealed::{References, Vault};
use crate::domain::fail::invalid;
use crate::domain::secret;

/// The settings in force, and the file they are kept in.
#[derive(Debug)]
pub struct Globals {
    path: PathBuf,
    vault: Vault,
    state: RwLock<State>,
}

#[derive(Clone, Debug)]
struct State {
    config: Arc<v1::GlobalConfig>,
    references: References,
    is_saved: bool,
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

impl Globals {
    /// Reads the file over the defaults. No file is the first run.
    ///
    /// # Errors
    /// When there is a file and it cannot be read, parsed or decrypted. The
    /// gateway does not start then: on defaults, it would be one without its
    /// rules.
    pub fn load(path: &Path, encryption_key: Option<&str>) -> Result<Self> {
        let vault = Vault::new(encryption_key)?;
        let mut config = defaults()?;
        let refused = |why: String| invalid(format!("{}: {why}", path.display()));
        let is_saved = match fs::read(path) {
            Ok(text) => {
                let mut parser = Parser::new(&text);
                config.merge_json(&mut parser).and_then(|()| parser.finish()).map_err(|e| refused(e.to_string()))?;
                true
            }
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(e) => return Err(refused(e.to_string())),
        };
        let references = vault.open(&mut config, &var).map_err(|e| refused(e.message))?;
        if let Some(pow) = config.security_advanced.as_mut().and_then(|s| s.pow.as_mut())
            && (pow.secret.trim().is_empty() || pow.secret.trim().eq_ignore_ascii_case("changeme"))
        {
            // Everyone knows the one it was shipped with.
            pow.secret = HEXLOWER.encode(&secret::random::<32>()?);
        }
        Ok(Self { path: path.to_owned(), vault, state: RwLock::new(State { config: Arc::new(config), references, is_saved }) })
    }

    fn read(&self) -> State {
        self.state.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// The settings in force.
    pub fn get(&self) -> Arc<v1::GlobalConfig> {
        self.state.read().unwrap_or_else(PoisonError::into_inner).config.clone()
    }

    /// Whether there is a file, which setup writes.
    pub fn is_saved(&self) -> bool {
        self.read().is_saved
    }

    /// Whether the session key is named by reference rather than written.
    pub fn has_session_key_reference(&self) -> bool {
        self.read().references.has_session_key()
    }

    /// Changes the settings, in the file first: what could not be saved does
    /// not take effect.
    ///
    /// # Errors
    /// When the change is refused or the file cannot be written.
    pub fn update<T>(&self, change: impl FnOnce(&mut v1::GlobalConfig) -> Result<T>) -> Result<T> {
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let mut config = v1::GlobalConfig::clone(&state.config);
        let out = change(&mut config)?;
        let mut written = config.clone();
        self.vault.close(&mut written, &state.references)?;
        let text = gateon_proto::json::encode_file(&written).map_err(Error::internal)?;
        write_whole(&self.path, &text)?;
        state.config = Arc::new(config);
        state.is_saved = true;
        Ok(out)
    }
}

/// Replaces a file in one step, readable by its owner alone: a crash leaves
/// the old one or the new one.
fn write_whole(path: &Path, text: &[u8]) -> Result<()> {
    let mut beside = path.as_os_str().to_owned();
    beside.push(".new");
    let beside = PathBuf::from(beside);
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&beside)?;
    file.write_all(text)?;
    file.sync_all()?;
    fs::rename(&beside, path)?;
    Ok(())
}

fn advanced_defaults() -> Result<v1::SecurityAdvancedConfig> {
    Ok(v1::SecurityAdvancedConfig {
        deception: Some(v1::DeceptionConfig::default()),
        tarpit: Some(v1::TarpitConfig::default()),
        entropy: Some(v1::EntropyConfig::default()),
        behavioral: Some(v1::BehavioralConfig::default()),
        pow: Some(v1::PowConfig { secret: HEXLOWER.encode(&secret::random::<32>()?), ..v1::PowConfig::default() }),
        ip_reputation: Some(v1::IPReputationConfig::default()),
        ..v1::SecurityAdvancedConfig::default()
    })
}

/// The settings of a gateway nobody has configured.
fn defaults() -> Result<v1::GlobalConfig> {
    let clamav = v1::ClamavConfig {
        docker_image: "clamav/clamav:latest".into(),
        full_scan_schedule: "0 2 * * *".into(),
        low_resource_mode: true,
        clamav_addr: "tcp://localhost:3310".into(),
        ..v1::ClamavConfig::default()
    };
    let session_key = if var("GATEON_SESSION_KEY").is_some() { "$env:GATEON_SESSION_KEY" } else { "" };
    Ok(v1::GlobalConfig {
        tls: Some(v1::TlsConfig::default()),
        redis: Some(v1::RedisConfig::default()),
        otel: Some(v1::OtelConfig::default()),
        log: Some(v1::LogConfig {
            level: "info".into(),
            development: true,
            format: "text".into(),
            path_stats_retention_days: 7,
            ..v1::LogConfig::default()
        }),
        auth: Some(v1::AuthConfig { paseto_secret: session_key.into(), ..v1::AuthConfig::default() }),
        transport: Some(v1::TransportConfig::default()),
        waf: Some(v1::WafConfig { paranoia_level: 1, clamav: Some(clamav), ..v1::WafConfig::default() }),
        ha: Some(v1::HaConfig::default()),
        anomaly_detection: Some(v1::AnomalyDetectionConfig {
            sensitivity: 0.5,
            check_interval_seconds: 60,
            ..v1::AnomalyDetectionConfig::default()
        }),
        ebpf: Some(v1::EbpfConfig::default()),
        management: Some(v1::ManagementConfig {
            bind: "0.0.0.0".into(),
            port: "8080".into(),
            allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
            ..v1::ManagementConfig::default()
        }),
        geoip: Some(v1::GeoIPConfig { enabled: true, auto_update: true, update_interval_days: 30, ..v1::GeoIPConfig::default() }),
        debugger: Some(v1::DebuggerConfig { max_body_size: 64 * 1024, ..v1::DebuggerConfig::default() }),
        security_advanced: Some(advanced_defaults()?),
        alerting: Some(v1::AlertingConfig::default()),
        audit: Some(v1::AuditConfig::default()),
        profile: "standard".into(),
        ..v1::GlobalConfig::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch;

    const KEY: Option<&str> = Some("an encryption key of some length");

    #[test]
    fn a_file_is_read_over_the_defaults_and_written_back() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let path = dir.path().join("global.json");
        fs::write(
            &path,
            br#"{"management": {"port": "9000"}, "waf": {"enabled": true}, "log": {"level": "debug"}, "gone": {"x": [1]}}"#,
        )?;
        let globals = Globals::load(&path, None)?;
        let check = |config: &v1::GlobalConfig| {
            let management = config.management.clone().unwrap_or_default();
            assert_eq!(
                (management.bind.as_str(), management.port.as_str(), management.allowed_ips.len()),
                ("0.0.0.0", "9000", 2)
            );
            assert!(config.waf.as_ref().is_some_and(|w| w.enabled && w.paranoia_level == 1 && w.clamav.is_some()));
            assert!(config.log.as_ref().is_some_and(|l| l.level == "debug" && l.path_stats_retention_days == 7));
        };
        check(&globals.get());
        globals.update(|config| {
            config.profile = "minimal".into();
            config.geoip.get_or_insert_default().enabled = false;
            config.tls.get_or_insert_default().certificates.clear();
            Ok(())
        })?;
        let again = Globals::load(&path, None)?;
        check(&again.get());
        assert!(again.get().geoip.as_ref().is_some_and(|g| !g.enabled), "what was turned off came back on");
        again.update(|config| {
            config.management.get_or_insert_default().allowed_ips.clear();
            Ok(())
        })?;
        let management = Globals::load(&path, None)?.get().management.clone().unwrap_or_default();
        assert!(management.allowed_ips.is_empty(), "a list that was emptied filled again");
        globals.update(|_| Ok(()))?;
        let again = Globals::load(&path, None)?;
        assert_eq!(again.get(), globals.get());
        assert!(fs::read_to_string(&path)?.contains("\n  \"security_advanced\": {"));
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::MetadataExt::mode(&fs::metadata(&path)?) & 0o777, 0o600);
        Ok(())
    }

    #[test]
    fn a_file_that_cannot_be_understood_stops_the_gateway() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let path = dir.path().join("global.json");
        assert!(!Globals::load(&path, None)?.is_saved());
        for text in [
            "",
            "{",
            "[]",
            r#"{"waf": {"enabled": "maybe"}}"#,
            r#"{"auth": {"paseto_secret": "$env:GATEON_TEST_UNSET"}}"#,
            r#"{"auth": {"paseto_secret": "enc:AAAA"}}"#,
        ] {
            fs::write(&path, text)?;
            assert!(Globals::load(&path, None).is_err_and(|e| e.message.contains("global.json: ")), "{text}");
        }
        Ok(())
    }

    #[test]
    fn secrets_are_encrypted_and_references_stay_references() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let path = dir.path().join("global.json");
        fs::write(&path, br#"{"auth": {"paseto_secret": "$env:PATH", "database_url": "postgres://u:hunter2@db/g"}}"#)?;
        let globals = Globals::load(&path, KEY)?;
        assert!(globals.has_session_key_reference());
        globals.update(|_| Ok(()))?;
        let text = fs::read_to_string(&path)?;
        assert!(text.contains(r#""paseto_secret": "$env:PATH""#) && text.contains(r#""database_url": "enc:"#), "{text}");
        assert!(!text.contains("hunter2"));
        assert_eq!(Globals::load(&path, KEY)?.get(), globals.get());
        assert!(Globals::load(&path, Some("another encryption key entirely")).is_err());
        globals.update(|config| {
            config.auth.get_or_insert_default().paseto_secret = "0123456789abcdef0123456789abcdef".into();
            Ok(())
        })?;
        assert!(!fs::read_to_string(&path)?.contains("$env:PATH"));
        Ok(())
    }

    #[test]
    fn what_is_refused_changes_nothing() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let globals = Globals::load(&dir.path().join("missing").join("global.json"), None)?;
        let before = globals.get();
        let change = |config: &mut v1::GlobalConfig| {
            config.profile = "x".into();
            Ok(())
        };
        assert!(globals.update(change).is_err());
        assert!(globals.update(|_| Err::<(), _>(invalid("no"))).is_err());
        assert_eq!(globals.get(), before);
        Ok(())
    }
}
