// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the environment says of newer releases.

use std::path::{Path, PathBuf};
use std::time::Duration;

use beerus::Result;
use gateon_proto::v1::{InstallKind, UpdateScope};

use crate::domain::fail::invalid;
use crate::domain::policy::duration;
use crate::domain::release::{Pinned, keys, window};

const USUAL: Duration = Duration::from_secs(24 * 60 * 60);
const BOUNDS: (Duration, Duration) = (Duration::from_secs(60 * 60), Duration::from_secs(30 * 24 * 60 * 60));

/// The directory of the program that is root.
pub const STATE: &str = "/var/lib/gateon-upgrade";
/// What `systemctl enable gateon-upgrade.path` makes. Whoever may not ask
/// systemd can still see it.
const WATCHER: &str = "/etc/systemd/system/multi-user.target.wants/gateon-upgrade.path";
const PATIENCE: &str = "GATEON_UPGRADE_READY_TIMEOUT";
/// How long a new gateway may take: when nobody says, at least, at the most.
const ANSWERED: (Duration, Duration, Duration) = (Duration::from_secs(90), Duration::from_secs(15), Duration::from_secs(15 * 60));
/// The release this is: `GATEON_VERSION` when it was built, as a release's
/// build sets it.
pub const VERSION: &str = match option_env!("GATEON_VERSION") {
    Some(version) => version,
    None => "dev",
};

/// What the environment says of newer releases.
#[derive(Clone, Debug)]
pub struct UpdatesEnv {
    /// Nobody is ever asked for one.
    pub is_off: bool,
    /// Where they are, where the settings do not say.
    pub source: Option<String>,
    /// How often it is asked.
    pub every: Duration,
    /// What may be installed when nobody asks.
    pub automatic: Pinned,
    /// What keeps the gateway running.
    pub install: InstallKind,
    /// The release that runs.
    pub running: String,
    /// The release that was seen to run on what this one leaves, if one was.
    pub compatible_with: String,
    /// Whom releases are believed.
    pub keys: Vec<Vec<u8>>,
    /// Where the program that is root says how an upgrade stands.
    pub state: PathBuf,
    /// What is there when systemd starts that program for a request.
    pub watcher: PathBuf,
    /// How long a new gateway may take until it is there.
    pub patience: Duration,
    /// Whether a database is copied before it is changed.
    pub keeps_copies: bool,
}

impl UpdatesEnv {
    /// Reads it. Whatever cannot be understood is refused: each of these
    /// keeps the gateway from doing something by itself.
    ///
    /// # Errors
    /// When a variable is not what it has to be.
    pub fn from(text: &dyn Fn(&str) -> Result<Option<String>>, is_there: &dyn Fn(&str) -> bool) -> Result<Self> {
        fn read<T>(name: &str, text: Option<String>, like: &str, read: impl Fn(&str) -> Option<T>) -> Result<Option<T>> {
            let refused = |text: &str| invalid(format!("{name} is {text:?}; it has to be {like}"));
            text.map(|text| read(&text).ok_or_else(|| refused(&text))).transpose()
        }
        let yes_or_no = |name: &str| read(name, text(name)?, "true or false", truth);
        let scope = |t: &str| match t.to_ascii_lowercase().as_str() {
            "patch" => Some(UpdateScope::Patch),
            "minor" => Some(UpdateScope::Minor),
            "major" => Some(UpdateScope::Major),
            _ => None,
        };
        let (every, scopes, times) = ("GATEON_UPDATE_CHECK_INTERVAL", "GATEON_UPDATE_AUTO_SCOPE", "GATEON_UPDATE_WINDOW");
        let install = if text("KUBERNETES_SERVICE_HOST")?.is_some() {
            InstallKind::Kubernetes
        } else if is_there("/.dockerenv") || is_there("/run/.containerenv") {
            InstallKind::Container
        } else if text("INVOCATION_ID")?.is_some() {
            InstallKind::Systemd
        } else {
            InstallKind::Other
        };
        Ok(Self {
            is_off: yes_or_no("GATEON_UPDATE_CHECK")? == Some(false),
            source: text("GATEON_UPDATE_SOURCE")?,
            every: read(every, text(every)?, "a time such as 12h", duration)?.unwrap_or(USUAL).clamp(BOUNDS.0, BOUNDS.1),
            automatic: Pinned {
                is_on: yes_or_no("GATEON_UPDATE_AUTO_INSTALL")?,
                scope: read(scopes, text(scopes)?, "patch, minor or major", scope)?,
                window: read(times, text(times)?, "two times such as 02:00-04:00", window)?,
            },
            install,
            running: VERSION.into(),
            compatible_with: option_env!("GATEON_COMPATIBLE_WITH").unwrap_or_default().into(),
            keys: keys(),
            state: STATE.into(),
            watcher: WATCHER.into(),
            patience: read(PATIENCE, text(PATIENCE)?, "a time such as 90s", duration)?
                .unwrap_or(ANSWERED.0)
                .clamp(ANSWERED.1, ANSWERED.2),
            keeps_copies: yes_or_no("GATEON_MIGRATION_BACKUP")? != Some(false),
        })
    }

    /// Whether there is something at `path`.
    pub fn is_there(path: &str) -> bool {
        Path::new(path).exists()
    }
}

fn truth(text: &str) -> Option<bool> {
    match text.to_ascii_lowercase().as_str() {
        "1" | "t" | "true" | "yes" => Some(true),
        "0" | "f" | "false" | "no" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(set: &[(&str, &str)], there: &str) -> Result<UpdatesEnv> {
        let text = |name: &str| Ok(set.iter().find(|(n, _)| *n == name).map(|(_, value)| (*value).to_owned()));
        UpdatesEnv::from(&text, &|path| path == there)
    }

    #[test]
    fn what_it_says_is_what_is_done() -> Result<()> {
        let usual = env(&[], "")?;
        assert!(!usual.is_off && usual.source.is_none() && usual.every == USUAL && usual.automatic.is_on.is_none());
        let all = [
            ("GATEON_UPDATE_CHECK", "False"),
            ("GATEON_UPDATE_CHECK_INTERVAL", "1s"),
            ("GATEON_UPDATE_AUTO_INSTALL", "0"),
            ("GATEON_UPDATE_AUTO_SCOPE", "Minor"),
            ("GATEON_UPDATE_WINDOW", "01:00-02:30"),
            ("GATEON_UPGRADE_READY_TIMEOUT", "2m"),
            ("GATEON_MIGRATION_BACKUP", "no"),
        ];
        assert!(usual.keeps_copies && usual.patience == ANSWERED.0);
        let said = env(&all, "")?;
        assert!(said.is_off && said.every == BOUNDS.0 && said.automatic.is_on == Some(false));
        assert_eq!((said.automatic.scope, said.automatic.window), (Some(UpdateScope::Minor), Some((60, 150))));
        assert!(!said.keeps_copies && said.patience == Duration::from_secs(120));
        assert_eq!(env(&[("GATEON_UPGRADE_READY_TIMEOUT", "1s")], "")?.patience, ANSWERED.1);
        for (name, _) in all {
            assert!(env(&[(name, "sometimes")], "").is_err_and(|e| e.message.contains(name)), "{name}");
        }
        Ok(())
    }

    #[test]
    fn what_keeps_it_running_is_known() -> Result<()> {
        let (pod, unit) = (("KUBERNETES_SERVICE_HOST", "10.0.0.1"), ("INVOCATION_ID", "1"));
        for (set, there, kind) in [
            (&[pod, unit][..], "/.dockerenv", InstallKind::Kubernetes),
            (&[unit], "/run/.containerenv", InstallKind::Container),
            (&[unit], "", InstallKind::Systemd),
            (&[], "", InstallKind::Other),
        ] {
            assert_eq!(env(set, there)?.install, kind);
        }
        Ok(())
    }
}
