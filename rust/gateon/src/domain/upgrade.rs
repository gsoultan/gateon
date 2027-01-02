// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Replacing one release of the gateway by another: what the gateway and the
//! program that does it, which is root, write down for each other.
//!
//! A file of these may be read by the release before or after the one that
//! wrote it. What a reader does not know it passes over, and whatever is
//! added later has to be an [`Option`].

use gateon_proto::v1::{UpdateScope, UpgradePhase, UpgradeReason, UpgradeRecord};
use kinetio_http::json::{FromJson, ToJson};

use super::release::{Version, is_signed, listed, sum_of};

/// The directory in the gateway's own where it leaves what it asks for.
pub const SPOOL: &str = "upgrade";
/// What is left there.
pub const REQUEST: &str = "request.json";
/// The list of a release's files.
pub const LIST: &str = "checksums.txt";
/// Who signed it.
pub const SIGNATURE: &str = "checksums.txt.sig";
/// Where a gateway says that it is there.
pub const READY: &str = "ready.json";
/// Where it says what it did to its databases.
pub const CHANGES: &str = "migrated.json";
/// Where the program that is root says how it stands.
pub const STATUS: &str = "status.json";
/// And how it went before.
pub const HISTORY: &str = "history.json";
/// How many of the last upgrades are remembered.
pub const REMEMBERED: usize = 20;
/// The longest name somebody is remembered by.
const LONGEST_NAME: usize = 128;

/// Where it stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ToJson, FromJson)]
pub enum Phase {
    /// The gateway fetches the release.
    #[json(rename = "downloading")]
    Downloading,
    /// The gateway waits for the program that is root.
    #[json(rename = "requested")]
    Requested,
    /// The release is checked and put in place.
    #[json(rename = "installing")]
    Installing,
    /// The new gateway has to say that it is there.
    #[json(rename = "restarting")]
    Restarting,
    /// The one before has to.
    #[json(rename = "rolling_back")]
    RollingBack,
    /// The new one is there.
    #[json(rename = "succeeded")]
    Succeeded,
    /// The one before is back.
    #[json(rename = "rolled_back")]
    RolledBack,
    /// Nothing was changed.
    #[json(rename = "refused")]
    Refused,
    /// The new one is installed and has not said that it is there.
    #[json(rename = "failed")]
    Failed,
}

/// Why it ended as it did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ToJson, FromJson)]
pub enum Reason {
    /// Nobody we believe has signed the list.
    #[json(rename = "signature")]
    Signature,
    /// The archive is not the one on the list.
    #[json(rename = "checksum")]
    Checksum,
    /// The list or the archive cannot be read.
    #[json(rename = "malformed")]
    Malformed,
    /// It is not newer than what there is.
    #[json(rename = "not_newer")]
    NotNewer,
    /// This build believes nobody.
    #[json(rename = "no_key")]
    NoKey,
    /// It could not be put in place.
    #[json(rename = "install")]
    Install,
    /// The new gateway did not say that it is there.
    #[json(rename = "not_ready")]
    NotReady,
    /// It changed a database that the one before cannot use, and of which
    /// there is no copy.
    #[json(rename = "migrated")]
    Migrated,
    /// It could not be fetched.
    #[json(rename = "download")]
    Download,
    /// The program that is root never came.
    #[json(rename = "helper")]
    Helper,
    /// Somebody wanted the one before back.
    #[json(rename = "requested")]
    Requested,
    /// There is none before.
    #[json(rename = "no_previous")]
    NoPrevious,
    /// The one before needs its database back, which somebody has to say.
    #[json(rename = "needs_restore")]
    NeedsRestore,
    /// The one before did not say that it is there.
    #[json(rename = "previous_not_ready")]
    PreviousNotReady,
}

impl Phase {
    /// Whether it is over.
    pub fn is_over(self) -> bool {
        matches!(self, Self::Succeeded | Self::RolledBack | Self::Refused | Self::Failed)
    }

    fn named(self) -> UpgradePhase {
        match self {
            Self::Downloading => UpgradePhase::Downloading,
            Self::Requested => UpgradePhase::Requested,
            Self::Installing => UpgradePhase::Installing,
            Self::Restarting => UpgradePhase::Restarting,
            Self::RollingBack => UpgradePhase::RollingBack,
            Self::Succeeded => UpgradePhase::Succeeded,
            Self::RolledBack => UpgradePhase::RolledBack,
            Self::Refused => UpgradePhase::Refused,
            Self::Failed => UpgradePhase::Failed,
        }
    }
}

impl Reason {
    /// Whether it is one of a rollback that somebody asked for.
    pub fn is_of_a_wish(self) -> bool {
        matches!(self, Self::Requested | Self::NoPrevious | Self::NeedsRestore | Self::PreviousNotReady)
    }

    fn named(self) -> UpgradeReason {
        match self {
            Self::Signature => UpgradeReason::Signature,
            Self::Checksum => UpgradeReason::Checksum,
            Self::Malformed => UpgradeReason::Malformed,
            Self::NotNewer => UpgradeReason::NotNewer,
            Self::NoKey => UpgradeReason::NoKey,
            Self::Install => UpgradeReason::Install,
            Self::NotReady => UpgradeReason::NotReady,
            Self::Migrated => UpgradeReason::Migrated,
            Self::Download => UpgradeReason::Download,
            Self::Helper => UpgradeReason::Helper,
            Self::Requested => UpgradeReason::Requested,
            Self::NoPrevious => UpgradeReason::NoPrevious,
            Self::NeedsRestore => UpgradeReason::NeedsRestore,
            Self::PreviousNotReady => UpgradeReason::PreviousNotReady,
        }
    }
}

/// An upgrade, or a rollback that somebody asked for.
#[derive(Clone, Debug, PartialEq, ToJson, FromJson)]
pub struct Upgrade {
    /// Where it stands.
    pub phase: Phase,
    /// Why.
    pub reason: Option<Reason>,
    /// The release that is installed, or that is to go.
    pub target: String,
    /// The one before.
    pub previous: String,
    /// Which release has to say that it is there.
    pub expect: Option<String>,
    /// What it has to say.
    pub nonce: Option<String>,
    /// Whether the one before puts the copies of its databases back.
    pub restore_database: bool,
    /// Whether it runs on what the new one made of them.
    pub database_kept: bool,
    /// Who wanted it.
    pub requested_by: String,
    /// Whether nobody did.
    pub automatic: bool,
    /// When it began, in seconds since 1970.
    pub started_at: i64,
    /// When it was over, or 0.
    pub finished_at: i64,
}

impl Upgrade {
    /// One that begins.
    pub fn begun(phase: Phase, target: &str, previous: &str, at: i64) -> Self {
        Self {
            phase,
            reason: None,
            target: target.to_owned(),
            previous: previous.to_owned(),
            expect: None,
            nonce: None,
            restore_database: false,
            database_kept: false,
            requested_by: String::new(),
            automatic: false,
            started_at: at,
            finished_at: 0,
        }
    }

    /// As the management API tells of it, which is without the nonce.
    pub fn record(&self) -> UpgradeRecord {
        let is_back = self.phase == Phase::RolledBack;
        UpgradeRecord {
            phase: self.phase.named(),
            reason: self.reason.map_or(UpgradeReason::Unspecified, Reason::named),
            target_version: self.target.clone(),
            previous_version: self.previous.clone(),
            started_at: self.started_at,
            finished_at: self.finished_at,
            requested_by: self.requested_by.clone(),
            automatic: self.automatic,
            database_restored: self.restore_database && is_back,
            database_kept: self.database_kept && is_back,
        }
    }
}

/// What of an [`Upgrade`] a gateway that starts has to know. It is all that
/// one release must be able to read of what another wrote.
#[derive(Clone, Debug, PartialEq, FromJson)]
pub struct Awaited {
    /// Where it stands.
    pub phase: Phase,
    /// The release that was installed.
    pub target: String,
    /// Which release has to say that it is there.
    pub expect: Option<String>,
    /// What it has to say.
    pub nonce: Option<String>,
    /// Whether copies are to be put back.
    pub restore_database: Option<bool>,
}

impl Awaited {
    /// What the gateway of this release has to say, if it is waited for.
    pub fn nonce_of(&self, release: &str) -> Option<&str> {
        let is_waiting = matches!(self.phase, Phase::Restarting | Phase::RollingBack);
        let is_this = self.expect.as_deref().is_some_and(|expected| is_same(expected, release));
        self.nonce.as_deref().filter(|nonce| is_waiting && is_this && !nonce.is_empty())
    }
}

/// What the gateway asks of the program that is root.
#[derive(Clone, Debug, PartialEq, ToJson, FromJson)]
pub struct Request {
    /// The release to install, or that was before.
    pub version: String,
    /// Who wants it. Nobody relies on it.
    pub requested_by: String,
    /// Whether nobody does.
    pub automatic: bool,
    /// Whether the one before is to come back.
    pub rollback: bool,
}

/// What a gateway says when it is there.
#[derive(Clone, Debug, PartialEq, ToJson, FromJson)]
pub struct Ready {
    /// Which it is.
    pub version: String,
    /// What it had to say.
    pub nonce: String,
}

/// What a gateway did to a database.
#[derive(Clone, Debug, PartialEq, ToJson, FromJson)]
pub struct Changed {
    /// `sqlite` or `postgres`.
    pub dialect: String,
    /// The file, if it is one.
    pub database: String,
    /// The copy from before, if there is one.
    pub backup: String,
    /// Whether it is done with it.
    pub done: bool,
}

/// What a gateway did to its databases when it started.
#[derive(Clone, Debug, PartialEq, ToJson, FromJson)]
pub struct Changes {
    /// Which it is.
    pub version: String,
    /// The release that was seen to run on what this one leaves.
    pub compatible_with: String,
    /// Each database.
    pub runs: Vec<Changed>,
}

impl Changes {
    /// Whether a copy of each is there to be put back. Nobody puts back
    /// one on a server, which others may use.
    pub fn can_be_undone(&self) -> bool {
        self.runs.iter().all(Changed::is_restorable)
    }

    /// Whether `previous` runs on them as they are.
    pub fn suit(&self, previous: &str) -> bool {
        self.runs.is_empty() || is_same(&self.compatible_with, previous)
    }
}

impl Changed {
    /// Whether a copy of it is there to be put back.
    pub fn is_restorable(&self) -> bool {
        self.dialect == "sqlite" && !self.backup.is_empty() && !self.database.is_empty()
    }
}

/// The SHA-256 of the archive of `version` for this kind of machine, by a list
/// that somebody we believe has signed.
///
/// # Errors
/// Why there is none.
pub fn vouched(keys: &[Vec<u8>], list: &[u8], signature: &[u8], version: Version, machine: &str) -> Result<Vec<u8>, Reason> {
    if keys.is_empty() {
        return Err(Reason::NoKey);
    }
    if !is_signed(keys, list, signature) {
        return Err(Reason::Signature);
    }
    let is_it = listed(list).is_ok_and(|listed| listed == version);
    sum_of(list, &version.archive(machine)).filter(|_| is_it).ok_or(Reason::Malformed)
}

/// Whether both name one release, with a `v` in front or not.
pub fn is_same(one: &str, other: &str) -> bool {
    let bare = |name: &str| name.strip_prefix('v').unwrap_or(name).to_owned();
    !bare(one).is_empty() && bare(one) == bare(other)
}

/// Which release can be put back where `installed` is, by what was done, the
/// last first.
///
/// One program is kept, the one that the last upgrade replaced. What was
/// refused changed nothing. Anything else that is no upgrade to just this
/// release leaves nothing to go back to: after a rollback both are the same,
/// and of what a package manager installed nothing was kept.
pub fn previous<'a>(history: &'a [Upgrade], installed: &str) -> Option<&'a str> {
    let last = history.iter().find(|one| one.phase != Phase::Refused)?;
    let stands = matches!(last.phase, Phase::Succeeded | Phase::Failed) && is_same(&last.target, installed);
    Some(last.previous.as_str()).filter(|previous| stands && !previous.is_empty() && !is_same(previous, installed))
}

/// A name as it may be shown.
pub fn shown_name(name: &str) -> String {
    name.chars().filter(|c| !c.is_control()).take(LONGEST_NAME).collect()
}

/// Whether nobody has to be asked to go from `running` to `next`.
pub fn may_go(scope: UpdateScope, running: Version, next: Version) -> bool {
    next > running
        && match scope {
            UpdateScope::Major => true,
            UpdateScope::Minor => running.major() == next.major(),
            _ => running.minor() == next.minor(),
        }
}

/// Whether a minute of the day is in this part of it, which may go over
/// midnight. One that ends when it begins is all day.
pub fn is_within((from, to): (u32, u32), minute: u32) -> bool {
    if from < to { (from..to).contains(&minute) } else { from == to || minute >= from || minute < to }
}

#[cfg(test)]
mod tests {
    use beerus::{Error, Result};
    use kinetio_http::json;

    use super::*;
    use crate::domain::release::tests::{list, signed};

    fn ended(phase: Phase, target: &str, previous: &str) -> Upgrade {
        Upgrade { finished_at: 2, ..Upgrade::begun(phase, target, previous, 1) }
    }

    #[test]
    fn only_what_the_last_upgrade_replaced_can_come_back() {
        let up = ended(Phase::Succeeded, "1.1.0", "1.0.0");
        let refused = ended(Phase::Refused, "1.2.0", "1.1.0");
        assert_eq!(previous(&[refused.clone(), up.clone()], "v1.1.0"), Some("1.0.0"));
        assert_eq!(previous(&[ended(Phase::Failed, "1.1.0", "1.0.0")], "1.1.0"), Some("1.0.0"));
        for (history, installed) in [
            (vec![], "1.1.0"),
            (vec![refused], "1.1.0"),
            // Something else was installed since, by somebody else.
            (vec![up.clone()], "1.2.0"),
            (vec![ended(Phase::RolledBack, "1.1.0", "1.0.0"), up.clone()], "1.1.0"),
            (vec![ended(Phase::Succeeded, "1.1.0", "")], "1.1.0"),
            (vec![ended(Phase::Succeeded, "1.1.0", "1.1.0")], "1.1.0"),
            (vec![ended(Phase::Restarting, "1.1.0", "1.0.0"), up], "1.1.0"),
        ] {
            assert_eq!(previous(&history, installed), None, "{history:?}");
        }
    }

    #[test]
    fn an_archive_is_vouched_for_by_a_signed_list_of_just_this_release() -> Result<()> {
        let list = list("1.2.3");
        let (key, signature) = signed(list.as_bytes())?;
        let version = |text: &str| Version::read(text).unwrap_or_default();
        let asked = |keys: &[Vec<u8>], of: &str, machine: &str| vouched(keys, list.as_bytes(), &signature, version(of), machine);
        let keys = [key];
        assert_eq!(asked(&keys, "1.2.3", "arm64"), Ok(vec![0xab; 32]));
        assert_eq!(asked(&[], "1.2.3", "arm64"), Err(Reason::NoKey));
        assert_eq!(asked(&[vec![1; 32]], "1.2.3", "arm64"), Err(Reason::Signature));
        // An old list is signed too, and is not of what was asked for.
        assert_eq!(asked(&keys, "1.2.4", "arm64"), Err(Reason::Malformed));
        assert_eq!(asked(&keys, "1.2.3", "riscv64"), Err(Reason::Malformed));
        Ok(())
    }

    #[test]
    fn a_gateway_knows_whether_it_is_waited_for() -> Result<()> {
        let read = |text: &str| json::from_str::<Awaited>(text).map_err(Error::internal);
        // What the program of another release wrote, with more in it and less.
        let waiting = read(
            r#"{"phase":"restarting","target":"1.1.0","previous":"1.0.0","expect":"1.1.0","nonce":"ab",
                "started_at":"2026-01-01T00:00:00Z","colour":[1]}"#,
        )?;
        assert_eq!((waiting.nonce_of("v1.1.0"), waiting.nonce_of("1.0.0")), (Some("ab"), None));
        for (phase, nonce) in [(Phase::RollingBack, Some("ab")), (Phase::Succeeded, None), (Phase::Installing, None)] {
            assert_eq!(Awaited { phase, ..waiting.clone() }.nonce_of("1.1.0"), nonce, "{phase:?}");
        }
        assert_eq!(read(r#"{"phase":"restarting","target":"1","expect":"1.1.0","nonce":""}"#)?.nonce_of("1.1.0"), None);
        // And our own.
        let own = Upgrade { expect: Some("1".into()), nonce: Some("x".into()), ..ended(Phase::RollingBack, "2", "1") };
        assert_eq!(read(&json::to_string(&own))?.nonce_of("1"), Some("x"));
        assert_eq!(json::from_str::<Upgrade>(&json::to_string(&own)).map_err(Error::internal)?, own);
        Ok(())
    }

    #[test]
    fn what_is_told_has_no_nonce_and_no_promise() {
        let mut one = Upgrade {
            reason: Some(Reason::NotReady),
            nonce: Some("secret".into()),
            restore_database: true,
            database_kept: true,
            ..ended(Phase::RollingBack, "2.0.0", "1.0.0")
        };
        // That it will be restored is not that it was.
        assert!(!one.record().database_restored && !one.record().database_kept);
        one.phase = Phase::RolledBack;
        let told = one.record();
        assert!(told.database_restored && told.database_kept && told.reason == UpgradeReason::NotReady);
        assert!(!format!("{told:?}").contains("secret"));
    }

    #[test]
    fn it_goes_by_itself_as_far_as_it_may() {
        let version = |text: &str| Version::read(text).unwrap_or_default();
        let running = version("1.2.3");
        for (next, patch, minor, major) in [
            ("1.2.4", true, true, true),
            ("1.3.0", false, true, true),
            ("2.2.4", false, false, true),
            ("1.2.3", false, false, false),
            ("1.2.2", false, false, false),
        ] {
            let may = [UpdateScope::Patch, UpdateScope::Minor, UpdateScope::Major].map(|s| may_go(s, running, version(next)));
            assert_eq!(may, [patch, minor, major], "{next}");
        }
    }

    #[test]
    fn a_night_goes_over_midnight() {
        let night = (23 * 60, 60);
        for (minute, is_in) in [(23 * 60, true), (0, true), (59, true), (60, false), (12 * 60, false)] {
            assert_eq!(is_within(night, minute), is_in, "{minute}");
            assert!(is_within((5, 5), minute));
        }
        assert!(is_within((120, 240), 120) && !is_within((120, 240), 240) && !is_within((120, 240), 119));
    }

    #[test]
    fn a_name_is_short_and_has_nothing_hidden_in_it() {
        assert_eq!(shown_name("ann\n\u{1b}[31m bob\u{85}"), "ann[31m bob");
        assert_eq!(shown_name(&"é".repeat(300)).chars().count(), LONGEST_NAME);
    }
}
