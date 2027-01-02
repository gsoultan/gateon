// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! `global.json`: the settings of the gateway as a whole.

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use beerus::{Error, Result};
use data_encoding::HEXLOWER;
use gateon_proto::v1;
use kinetio_http::json::Parser;
use kinetio_http::protobuf::Message;

use super::given::{self, Given};
use super::sealed::{self, References, Var, Vault};
use crate::domain::fail::invalid;
use crate::domain::secret;

/// The settings in force, and the file they are kept in.
#[derive(Debug)]
pub struct Globals {
    path: PathBuf,
    vault: Vault,
    given: Given,
    state: RwLock<State>,
    changes: AtomicU64,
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
        Self::load_in(&var, path, encryption_key)
    }

    fn load_in(var: Var<'_>, path: &Path, encryption_key: Option<&str>) -> Result<Self> {
        let vault = Vault::new(encryption_key)?;
        let mut config = defaults(var)?;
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
        let references = vault.open(&mut config, var).map_err(|e| refused(e.message))?;
        if let Some(pow) = config.security_advanced.as_mut().and_then(|s| s.pow.as_mut())
            && (pow.secret.trim().is_empty() || pow.secret.trim().eq_ignore_ascii_case("changeme"))
        {
            // Everyone knows the one it was shipped with.
            pow.secret = HEXLOWER.encode(&secret::random::<32>()?);
        }
        let given = given::fill(&mut config, var);
        let state = RwLock::new(State { config: Arc::new(config), references, is_saved });
        Ok(Self { path: path.to_owned(), vault, given, state, changes: AtomicU64::new(0) })
    }

    fn read(&self) -> State {
        self.state.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Begins with the settings in `seed` where there are none at `path`, as
    /// on a volume that is new. Says whether it did.
    ///
    /// # Errors
    /// When there is a seed and it cannot be taken: without it the gateway
    /// would be running on other settings than it was given.
    pub fn sow(seed: Option<&Path>, path: &Path) -> Result<bool> {
        let Some(seed) = seed.filter(|seed| *seed != path && !path.exists()) else { return Ok(false) };
        let refused = |e: std::io::Error| invalid(format!("GATEON_GLOBAL_CONFIG_SEED {}: {e}", seed.display()));
        let text = match fs::read(seed) {
            Ok(text) => text,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(refused(e)),
        };
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        write_whole(path, &text)?;
        Ok(true)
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

    /// Whether a secret is in the variable `name`.
    pub fn refers_to(&self, name: &str) -> bool {
        self.read().references.has(name)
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
        let references = state.references.clone();
        self.write(&mut state, config, references)?;
        Ok(out)
    }

    fn write(&self, state: &mut State, config: v1::GlobalConfig, references: References) -> Result<()> {
        let mut written = config.clone();
        self.given.take_out(&mut written);
        self.vault.close(&mut written, &references)?;
        let text = gateon_proto::json::encode_file(&written).map_err(Error::internal)?;
        write_whole(&self.path, &text)?;
        *state = State { config: Arc::new(config), references, is_saved: true };
        self.changes.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// How often they have changed. Read before the settings, it is never
    /// newer than they are.
    pub fn changes(&self) -> u64 {
        self.changes.load(Ordering::Acquire)
    }

    /// The settings as somebody who may change them sees them, or somebody
    /// who may only read.
    pub fn show(&self, can_write: bool) -> v1::GlobalConfig {
        let state = self.read();
        let mut config = v1::GlobalConfig::clone(&state.config);
        sealed::show(&mut config, &state.references, can_write);
        config
    }

    /// Reads what somebody sends to replace the settings: a section that was
    /// left out stays, and so does a secret that was sent back as shown.
    ///
    /// # Errors
    /// Which secret cannot be kept.
    pub fn receive(&self, mut update: v1::GlobalConfig, is_admin: bool) -> Result<Received> {
        let state = self.read();
        let mut stored = v1::GlobalConfig::clone(&state.config);
        keep_sections(&mut update, &stored);
        let references = sealed::keep(&mut update, &mut stored, &state.references, &var, is_admin)?;
        Ok(Received { config: update, references })
    }

    /// Puts received settings in force, in the file first.
    ///
    /// # Errors
    /// When the file cannot be written.
    pub fn replace(&self, received: Received) -> Result<()> {
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        self.write(&mut state, received.config, received.references)
    }
}

/// Settings that could be stored, with their secrets in place.
#[derive(Debug)]
pub struct Received {
    /// The settings.
    pub config: v1::GlobalConfig,
    references: References,
}

/// Gives each section `update` leaves out, and each part of one, what is
/// stored. Otherwise saving the firewall's settings would delete those of
/// sign-in.
fn keep_sections(update: &mut v1::GlobalConfig, stored: &v1::GlobalConfig) {
    macro_rules! keep {
        ($update:expr, $stored:expr, [$($section:ident)*]) => {
            $(if $update.$section.is_none() { $update.$section.clone_from(&$stored.$section); })*
        };
    }
    keep!(update, stored, [tls redis otel log auth transport waf ha anomaly_detection ebpf management geoip debugger
        security_advanced alerting audit rbac ai update cloudflare]);
    if update.profile.is_empty() {
        update.profile.clone_from(&stored.profile);
    }
    if let (Some(waf), Some(stored)) = (&mut update.waf, &stored.waf) {
        keep!(waf, stored, [clamav bot_management]);
    }
    if let (Some(advanced), Some(stored)) = (&mut update.security_advanced, &stored.security_advanced) {
        keep!(advanced, stored, [deception tarpit entropy behavioral pow ip_reputation tls_binding]);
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

fn advanced_defaults(pow: Option<String>) -> Result<v1::SecurityAdvancedConfig> {
    let secret = pow.map_or_else(|| Ok(HEXLOWER.encode(&secret::random::<32>()?)), Ok::<_, Error>)?;
    Ok(v1::SecurityAdvancedConfig {
        deception: Some(v1::DeceptionConfig::default()),
        tarpit: Some(v1::TarpitConfig::default()),
        entropy: Some(v1::EntropyConfig::default()),
        behavioral: Some(v1::BehavioralConfig::default()),
        pow: Some(v1::PowConfig { secret, ..v1::PowConfig::default() }),
        ip_reputation: Some(v1::IPReputationConfig::default()),
        ..v1::SecurityAdvancedConfig::default()
    })
}

/// The settings of a gateway nobody has configured.
fn defaults(var: Var<'_>) -> Result<v1::GlobalConfig> {
    let clamav = v1::ClamavConfig {
        docker_image: "clamav/clamav:latest".into(),
        full_scan_schedule: "0 2 * * *".into(),
        low_resource_mode: true,
        clamav_addr: "tcp://localhost:3310".into(),
        ..v1::ClamavConfig::default()
    };
    // Gateways that are one gateway have these from the same place. A file
    // that has its own keeps them.
    let secret = |name: &str| var(name).map(|_| format!("$env:{name}"));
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
        auth: Some(v1::AuthConfig { paseto_secret: secret("GATEON_SESSION_KEY").unwrap_or_default(), ..<_>::default() }),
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
        security_advanced: Some(advanced_defaults(secret("GATEON_POW_SECRET"))?),
        alerting: Some(v1::AlertingConfig::default()),
        audit: Some(v1::AuditConfig {
            signature_key: secret("GATEON_AUDIT_SIGNATURE_KEY").unwrap_or_default(),
            ..v1::AuditConfig::default()
        }),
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
    fn what_the_environment_says_is_in_force_and_not_written() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let path = dir.path().join("global.json");
        let email = |globals: &Globals| globals.get().tls.clone().unwrap_or_default().email;
        for said in ["a@a.example", "b@b.example"] {
            let var = |name: &str| (name == "GATEON_TLS_EMAIL").then(|| said.to_owned());
            let globals = Globals::load_in(&var, &path, None)?;
            assert_eq!(email(&globals), said);
            globals.update(|config| {
                config.log.get_or_insert_default().level = "debug".into();
                Ok(())
            })?;
            assert_eq!((email(&globals).as_str(), email(&Globals::load_in(&|_| None, &path, None)?).as_str()), (said, ""));
        }
        Ok(())
    }

    #[test]
    fn a_secret_of_the_environment_is_written_as_where_it_is() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let path = dir.path().join("global.json");
        let var = |name: &str| (name != "GATEON_ENCRYPTION_KEY").then(|| format!("the value of {name}"));
        let secrets = |globals: &Globals| {
            let config = globals.get();
            let pow = config.security_advanced.clone().and_then(|a| a.pow).unwrap_or_default().secret;
            (config.audit.clone().unwrap_or_default().signature_key, pow)
        };
        let of = |names: [&str; 2]| {
            let [key, pow] = names.map(|name| format!("the value of {name}"));
            (key, pow)
        };
        let globals = Globals::load_in(&var, &path, None)?;
        assert_eq!(secrets(&globals), of(["GATEON_AUDIT_SIGNATURE_KEY", "GATEON_POW_SECRET"]));
        assert!(globals.refers_to("GATEON_POW_SECRET") && !globals.refers_to("GATEON_POW"));
        globals.update(|_| Ok(()))?;
        let text = fs::read_to_string(&path)?;
        assert!(text.contains("$env:GATEON_AUDIT_SIGNATURE_KEY") && !text.contains("the value of"), "{text}");
        // Who has keys already keeps what was signed with them.
        let own = r#"{"audit": {"signature_key": "own"}, "security_advanced": {"pow": {"secret": "own too"}}}"#;
        fs::write(&path, own)?;
        assert_eq!(secrets(&Globals::load_in(&var, &path, None)?), ("own".into(), "own too".into()));
        Ok(())
    }

    #[test]
    fn a_seed_is_sown_once() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let (seed, path) = (dir.path().join("seed.json"), dir.path().join("new/global.json"));
        assert!(!Globals::sow(None, &path)? && !Globals::sow(Some(&seed), &path)? && !path.exists());
        assert!(Globals::sow(Some(dir.path()), &path).is_err(), "what is there and cannot be read stops the start");
        fs::write(&seed, "{}")?;
        assert!(Globals::sow(Some(&seed), &path)? && fs::read(&path)? == b"{}");
        fs::write(&path, r#"{"profile": "minimal"}"#)?;
        assert!(!Globals::sow(Some(&seed), &path)? && fs::read(&path)? != b"{}");
        Ok(())
    }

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

    #[test]
    fn what_is_left_out_stays() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let globals = Globals::load(&dir.path().join("global.json"), None)?;
        globals.update(|config| {
            config.management.get_or_insert_default().allowed_ips = vec!["10.0.0.0/8".into()];
            Ok(())
        })?;
        let before = globals.get();
        let waf = v1::WafConfig { enabled: true, ..v1::WafConfig::default() };
        let update = v1::GlobalConfig { waf: Some(waf.clone()), ..v1::GlobalConfig::default() };
        globals.replace(globals.receive(update, true)?)?;
        let clamav = before.waf.as_ref().and_then(|w| w.clamav.clone());
        assert!(clamav.is_some());
        let expected = v1::GlobalConfig { waf: Some(v1::WafConfig { clamav, ..waf }), ..v1::GlobalConfig::clone(&before) };
        assert_eq!(*globals.get(), expected);
        assert_eq!(*Globals::load(globals.path.as_path(), None)?.get(), expected);
        // Every section there is, by leaving out all of them.
        globals.replace(globals.receive(v1::GlobalConfig::default(), true)?)?;
        assert_eq!(*globals.get(), expected);
        Ok(())
    }
}
