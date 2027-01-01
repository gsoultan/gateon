// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Where a database is.

use std::fmt;
use std::path::{Component, Path, PathBuf};

use beerus::Result;
use gateon_proto::v1::{AuditConfig, AuthConfig, DatabaseConfig};

use crate::domain::fail::invalid;

const DEFAULT_FILE: &str = "gateon.db";

/// A database's address.
#[derive(Clone, PartialEq, Eq)]
pub enum Place {
    /// A file.
    Sqlite(PathBuf),
    /// A server's URL.
    Postgres(String),
}

/// Without the password: this is what logs and the setup page say.
impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(path) => write!(f, "{}", path.display()),
            Self::Postgres(url) => {
                let rest = url.split_once("://").map_or(url.as_str(), |(_, rest)| rest);
                let rest = rest.split('?').next().unwrap_or_default();
                f.write_str(rest.rsplit_once('@').map_or(rest, |(_, host)| host))
            }
        }
    }
}

impl fmt::Debug for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {self}", self.driver())
    }
}

/// A value inside a URL.
fn escape(text: &str) -> String {
    text.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { char::from(b).to_string() } else { format!("%{b:02X}") })
        .collect()
}

impl Place {
    /// The database the configuration names, or the file `gateon.db`. A
    /// relative file is in the data directory.
    ///
    /// # Errors
    /// When the configuration names an engine the gateway does not have.
    pub fn configured(auth: Option<&AuthConfig>, data_dir: &Path) -> Result<Self> {
        let Some(auth) = auth else { return Self::parse(DEFAULT_FILE, data_dir) };
        if let Some(config) = &auth.database_config
            && let Some(place) = Self::structured(config, data_dir)?
        {
            return Ok(place);
        }
        let named = [&auth.database_url, &auth.sqlite_path].into_iter().find(|s| !s.is_empty());
        Self::parse(named.map_or(DEFAULT_FILE, String::as_str), data_dir)
    }

    /// The database of the audit trail, where it has one of its own.
    ///
    /// # Errors
    /// As [`Place::configured`].
    pub fn of_trail(audit: Option<&AuditConfig>, auth: Option<&AuthConfig>, data_dir: &Path) -> Result<Option<Self>> {
        let Some(audit) = audit else { return Ok(None) };
        let place = match (audit.database_url.trim(), &audit.database_config) {
            ("", Some(config)) => Self::structured(config, data_dir)?,
            ("", None) => None,
            (url, _) => Some(Self::parse(url, data_dir)?),
        };
        Ok(place.filter(|place| !Self::configured(auth, data_dir).is_ok_and(|main| main == *place)))
    }

    /// The database a form describes, field by field.
    ///
    /// # Errors
    /// As [`Place::configured`].
    pub fn structured(config: &DatabaseConfig, data_dir: &Path) -> Result<Option<Self>> {
        match config.driver.as_str() {
            "" => Ok(None),
            "sqlite" => {
                Self::parse(if config.sqlite_path.is_empty() { DEFAULT_FILE } else { &config.sqlite_path }, data_dir).map(Some)
            }
            "postgres" | "postgresql" => {
                let host = if config.host.contains(':') { format!("[{}]", config.host) } else { escape(&config.host) };
                let port = if config.port == 0 { 5432 } else { config.port };
                let mode = if config.ssl_mode.is_empty() { "prefer" } else { &config.ssl_mode };
                let (user, password, database) = (escape(&config.user), escape(&config.password), escape(&config.database));
                Ok(Some(Self::Postgres(format!(
                    "postgres://{user}:{password}@{host}:{port}/{database}?sslmode={}",
                    escape(mode)
                ))))
            }
            other => Err(invalid(format!("the gateway has no database driver named {other:?}: use sqlite or postgres"))),
        }
    }

    /// Reads `postgres://…`, `sqlite://…`, `sqlite:…` or a file's path.
    ///
    /// # Errors
    /// For the URL of another engine.
    pub fn parse(text: &str, data_dir: &Path) -> Result<Self> {
        let text = text.trim();
        if text.starts_with("postgres://") || text.starts_with("postgresql://") {
            return Ok(Self::Postgres(text.to_owned()));
        }
        let path = text.strip_prefix("sqlite://").or_else(|| text.strip_prefix("sqlite:")).unwrap_or(text);
        if path.contains("://") {
            return Err(invalid("the gateway's database is SQLite or PostgreSQL: a file, or postgres://…"));
        }
        let path = path.split('?').next().filter(|p| !p.is_empty()).unwrap_or(DEFAULT_FILE);
        Ok(Self::Sqlite(data_dir.join(path)))
    }

    /// The engine.
    pub fn driver(&self) -> &'static str {
        match self {
            Self::Sqlite(_) => "sqlite",
            Self::Postgres(_) => "postgres",
        }
    }

    /// Refuses a file outside the data directory. Whoever completes setup
    /// names the database, and must not get to open any file of the host.
    ///
    /// # Errors
    /// When the file is, or may be, elsewhere.
    pub fn confine(&self, data_dir: &Path) -> Result<()> {
        let Self::Sqlite(path) = self else { return Ok(()) };
        let refused = || invalid("the database file must be inside the gateway's data directory");
        if path.components().any(|c| c == Component::ParentDir) || path.to_string_lossy().contains('\0') {
            return Err(refused());
        }
        // Compared where they are, not as they are written: a directory on
        // the way may be a link.
        let home = data_dir.canonicalize().map_err(|_| refused())?;
        let mut place = path.as_path();
        let place = loop {
            match place.canonicalize() {
                Ok(found) => break found,
                Err(_) => place = place.parent().ok_or_else(refused)?,
            }
        };
        if place.starts_with(&home) { Ok(()) } else { Err(refused()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_is_read_from_every_form_it_is_written_in() -> Result<()> {
        let dir = Path::new("/data");
        for (text, place) in [
            ("gateon.db", "/data/gateon.db"),
            ("sqlite:gateon.db", "/data/gateon.db"),
            ("sqlite:///srv/a.db?mode=rwc", "/srv/a.db"),
            ("postgres://gateon:p%40ss@db:5432/gateon?sslmode=require", "db:5432/gateon"),
        ] {
            assert_eq!(Place::parse(text, dir)?.to_string(), place, "{text}");
        }
        assert!(Place::parse("mysql://db/gateon", dir).is_err());
        let config = DatabaseConfig {
            driver: "postgres".into(),
            host: "db".into(),
            user: "ann".into(),
            password: "a/b@c".into(),
            database: "gateon".into(),
            ..DatabaseConfig::default()
        };
        let auth = AuthConfig { database_config: Some(config), database_url: "other.db".into(), ..AuthConfig::default() };
        let place = Place::configured(Some(&auth), dir)?;
        assert_eq!(place, Place::Postgres("postgres://ann:a%2Fb%40c@db:5432/gateon?sslmode=prefer".into()));
        assert_eq!(format!("{place:?}"), "postgres db:5432/gateon");
        assert_eq!(Place::configured(None, dir)?, Place::Sqlite("/data/gateon.db".into()));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn setup_cannot_name_a_file_elsewhere() -> Result<()> {
        let dir = crate::scratch::Dir::new()?;
        std::os::unix::fs::symlink("/", dir.path().join("out"))?;
        for (text, is_allowed) in [
            ("gateon.db", true),
            ("sub/gateon.db", true),
            ("postgres://db/gateon", true),
            ("../gateon.db", false),
            ("/etc/passwd", false),
            ("out/tmp/x.db", false),
            ("gateon.db\0/../../etc/passwd", false),
        ] {
            assert_eq!(Place::parse(text, dir.path())?.confine(dir.path()).is_ok(), is_allowed, "{text:?}");
        }
        Ok(())
    }
}
