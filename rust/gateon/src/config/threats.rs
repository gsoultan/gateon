// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the environment says of the findings that are kept.

use std::path::PathBuf;
use std::time::Duration;

use beerus::Result;

use super::env::{number, time};
use super::events::truth;

/// What the environment says of them. Each goes before the settings.
#[derive(Clone, Debug)]
pub struct ThreatEnv {
    /// Whether those whose time is over are archived.
    pub is_archived: Option<bool>,
    /// Where the archive is.
    pub archive: Option<PathBuf>,
    /// The most it takes, in megabytes.
    pub archive_keeps: Option<usize>,
    /// How long one finding stands for those that are like it.
    pub folds: Option<Duration>,
    /// How many may do so at once.
    pub open: Option<usize>,
    /// Whether the gateway turns attackers away by itself.
    pub acts: bool,
    /// Whether it does so for a grave incident alone.
    pub acts_on_incidents: bool,
    /// How many attacks of one build on a network are enough, and from how
    /// many addresses they may come.
    pub enough: (Option<usize>, Option<usize>),
    /// How long a build is turned away.
    pub build: Duration,
    /// The files and directories in which nothing should change.
    pub watched: Vec<PathBuf>,
    /// How often they are looked at.
    pub looks: Duration,
}

/// The shortest time between two looks at all files.
const SHORTEST: Duration = Duration::from_secs(10);
/// The longest a build may be turned away: a month.
const LONGEST: Duration = Duration::from_secs(30 * 24 * 60 * 60);

impl ThreatEnv {
    /// Reads it.
    ///
    /// # Errors
    /// When a variable is not what it has to be.
    pub fn from(text: &dyn Fn(&str) -> Result<Option<String>>) -> Result<Self> {
        let of = |name: &str, most| text(name)?.map(|said| number(name, &said, most)).transpose();
        let is_on = |name: &str| truth(name, text(name)?);
        let (build, looks) = ("GATEON_JA4_MITIGATION_TTL", "GATEON_FIM_INTERVAL");
        let watched = text("GATEON_FIM_PATHS")?.unwrap_or_default();
        Ok(Self {
            is_archived: is_on("GATEON_THREAT_ARCHIVE_ENABLED")?,
            archive: text("GATEON_THREAT_ARCHIVE_DIR")?.map(PathBuf::from),
            archive_keeps: of("GATEON_THREAT_ARCHIVE_MAX_MB", 1 << 30)?,
            folds: of("GATEON_THREAT_FOLD_WINDOW_SECONDS", 3_600)?.map(|seconds| Duration::from_secs(seconds as u64)),
            open: of("GATEON_THREAT_FOLD_MAX_OPEN", 65_536)?,
            acts: is_on("GATEON_MITIGATION_ENABLED")?.unwrap_or(true),
            acts_on_incidents: is_on("GATEON_MITIGATION_AUTO_SHUN")?.unwrap_or(false),
            enough: (of("GATEON_JA4_MITIGATE_AFTER", 1_000_000)?, of("GATEON_JA4_MAX_BLAST_RADIUS", 256)?),
            watched: watched.split(':').map(str::trim).filter(|path| !path.is_empty()).map(PathBuf::from).collect(),
            looks: time(looks, text(looks)?, Duration::from_secs(5 * 60))?.max(SHORTEST),
            build: time(build, text(build)?, Duration::from_secs(60 * 60))?.min(LONGEST),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_set_is_read_or_refused() -> Result<()> {
        let of = |set: &'static [(&str, &str)]| {
            ThreatEnv::from(&move |name| Ok(set.iter().find(|(of, _)| *of == name).map(|(_, said)| (*said).to_owned())))
        };
        let none = of(&[])?;
        assert!(none.is_archived.is_none() && none.archive.is_none() && none.archive_keeps.is_none());
        assert!(none.folds.is_none() && none.open.is_none() && none.enough == (None, None));
        assert!(none.acts && !none.acts_on_incidents && none.build == Duration::from_secs(3_600));
        assert!(none.watched.is_empty() && none.looks == Duration::from_secs(300));
        let all = of(&[
            ("GATEON_THREAT_ARCHIVE_ENABLED", "false"),
            ("GATEON_THREAT_ARCHIVE_DIR", "/a"),
            ("GATEON_THREAT_ARCHIVE_MAX_MB", "7"),
            ("GATEON_THREAT_FOLD_WINDOW_SECONDS", "90"),
            ("GATEON_THREAT_FOLD_MAX_OPEN", "5"),
            ("GATEON_MITIGATION_ENABLED", "false"),
            ("GATEON_MITIGATION_AUTO_SHUN", "true"),
            ("GATEON_JA4_MITIGATE_AFTER", "9"),
            ("GATEON_JA4_MAX_BLAST_RADIUS", "8"),
            ("GATEON_JA4_MITIGATION_TTL", "20m"),
            ("GATEON_FIM_PATHS", "/etc/a: /b ::"),
            ("GATEON_FIM_INTERVAL", "1s"),
        ])?;
        assert_eq!((all.is_archived, all.archive, all.archive_keeps), (Some(false), Some("/a".into()), Some(7)));
        assert_eq!((all.folds, all.open), (Some(Duration::from_secs(90)), Some(5)));
        assert!(!all.acts && all.acts_on_incidents && all.enough == (Some(9), Some(8)));
        assert_eq!(all.build, Duration::from_secs(1_200));
        assert_eq!((all.watched, all.looks), (vec!["/etc/a".into(), "/b".into()], SHORTEST));
        assert!(of(&[("GATEON_JA4_MITIGATE_AFTER", "0")]).is_err() && of(&[("GATEON_JA4_MITIGATION_TTL", "0")]).is_err());
        assert!(of(&[("GATEON_THREAT_ARCHIVE_ENABLED", "maybe")]).is_err());
        assert!(of(&[("GATEON_THREAT_ARCHIVE_MAX_MB", "0")]).is_err());
        assert!(of(&[("GATEON_THREAT_FOLD_WINDOW_SECONDS", "0")]).is_err());
        assert!(of(&[("GATEON_THREAT_FOLD_MAX_OPEN", "70000")]).is_err());
        Ok(())
    }
}
