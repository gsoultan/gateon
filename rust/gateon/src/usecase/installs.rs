// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The gateway's half of an upgrade: it fetches the release, sees that it is
//! vouched for, and asks the program that is root to install it. It may not
//! do that itself, and what it sees to is seen to again by who may.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use beerus::{Code, Error, Level, Result};
use gateon_proto::v1::{InstallKind, UpdateSignature, UpgradeBlocker, UpgradeStatus};
use jiff::Zoned;

use super::accounts::now;
use super::arrival::Arrival;
use super::control::Control;
use super::replace::MOST;
use super::trail::Note;
use super::updates::Updates;
use crate::config::UpdatesEnv;
use crate::data::folder::{Folder, PRIVATE};
use crate::data::package::{MACHINE, copy_if_it_is};
use crate::data::remote::fetch;
use crate::domain::fail::{BUSY, NOT_READY};
use crate::domain::release::{Automatic, MOST_LIST, MOST_SIGNATURE, Version, written};
use crate::domain::settings::is_source;
use crate::domain::upgrade::{
    CHANGES, Changes, HISTORY, LIST, Phase, READY, REQUEST, Reason, Request, SIGNATURE, SPOOL, STATUS, Upgrade, is_same,
    is_within, may_go, previous, shown_name, vouched,
};

/// How long the list, and the archive, may take to arrive.
const PATIENCE: (Duration, Duration) = (Duration::from_secs(20), Duration::from_secs(10 * 60));
/// How long a request may wait for the program that is root.
const GRACE: Duration = Duration::from_secs(90);
/// How old the word of that program is, in seconds, when it is taken for
/// dead and another upgrade may begin.
const DEAD: i64 = 30 * 60;
/// How often it is looked whether it is time for an upgrade that nobody has
/// to ask for, and how soon one is tried again that could not be had.
const LOOKED: (Duration, Duration) = (Duration::from_secs(5 * 60), Duration::from_secs(60 * 60));

/// What this gateway has asked for.
#[derive(Debug, Default)]
struct Hand {
    /// The upgrade, until the program that is root has it.
    own: Option<Upgrade>,
    /// What is to be fetched for it.
    next: Option<Request>,
    /// Since when that program is waited for.
    asked: Option<Instant>,
    /// When it was last looked whether it is time.
    looked: Option<Instant>,
    /// When one could not be had.
    missed: Option<Instant>,
}

/// See [`Hand`].
#[derive(Debug, Default)]
pub(super) struct Installs(Mutex<Hand>);

/// What there is to one release taking the place of another.
#[derive(Debug, Default)]
pub(super) struct Renewal {
    /// What is known of newer ones.
    pub updates: Updates,
    /// What is to be installed.
    pub installs: Installs,
    /// Who waits to hear that this one is there.
    pub arrival: Arrival,
}

impl Installs {
    fn with<T>(&self, of: impl FnOnce(&mut Hand) -> T) -> T {
        of(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Hand {
    fn refuse(&mut self, why: Reason) {
        if let Some(own) = &mut self.own {
            (own.phase, own.reason, own.finished_at) = (Phase::Refused, Some(why), now());
        }
        self.missed = Some(Instant::now());
    }
}

/// What the program that is root has said: how it stands, and how it went
/// before.
fn told(env: &UpdatesEnv) -> (Option<Upgrade>, Vec<Upgrade>) {
    let Ok(state) = Folder::open(&env.state) else { return (None, Vec::new()) };
    (state.facts(STATUS).ok(), state.facts(HISTORY).unwrap_or_default())
}

/// What it can be asked for, when it is there to be asked.
fn is_helped(env: &UpdatesEnv) -> bool {
    env.install == InstallKind::Systemd && env.watcher.symlink_metadata().is_ok()
}

/// Why a gateway cannot install a release.
fn blocker(env: &UpdatesEnv) -> UpgradeBlocker {
    if env.install != InstallKind::Systemd {
        UpgradeBlocker::Orchestrated
    } else if Version::read(&env.running).is_none() {
        UpgradeBlocker::DevelopmentBuild
    } else if env.keys.is_empty() {
        UpgradeBlocker::NoKey
    } else if is_helped(env) {
        UpgradeBlocker::Unspecified
    } else {
        UpgradeBlocker::NoHelper
    }
}

fn blocked() -> Error {
    Error::new(*NOT_READY, "this gateway cannot install a release itself; install it the way the gateway was installed")
}

fn busy() -> Error {
    Error::new(*BUSY, "an upgrade is being done already")
}

/// Where a release is, and for which machine.
#[derive(Clone, Copy, Debug)]
pub struct Release<'a> {
    /// The address of the releases.
    pub source: &'a str,
    /// Which.
    pub version: Version,
    /// Whom it is believed.
    pub keys: &'a [Vec<u8>],
    /// For what machine.
    pub machine: &'a str,
}

/// A release that arrived: its list, who signed that, and its archive.
#[derive(Debug)]
pub struct Arrived {
    list: Vec<u8>,
    signature: Vec<u8>,
    archive: Vec<u8>,
    sum: Vec<u8>,
    name: String,
}

impl Release<'_> {
    /// Fetches it, if it is vouched for.
    ///
    /// # Errors
    /// Why there is none.
    pub async fn fetch(&self) -> Result<Arrived, Reason> {
        if !is_source(self.source) {
            return Err(Reason::Download);
        }
        let name = self.version.archive(self.machine);
        let file = async |name: &str, most, patience| {
            fetch(&format!("{}/download/v{}/{name}", self.source, self.version), most, patience).await
        };
        let list = file(LIST, MOST_LIST, PATIENCE.0).await.map_err(|_| Reason::Download)?;
        let signature = file(SIGNATURE, MOST_SIGNATURE, PATIENCE.0)
            .await
            .map_err(|e| if e.code == Code::NOT_FOUND { Reason::Signature } else { Reason::Download })?;
        let sum = vouched(self.keys, &list, &signature, self.version, self.machine)?;
        let archive = file(&name, MOST.0, PATIENCE.1).await.map_err(|_| Reason::Download)?;
        Ok(Arrived { list, signature, archive, sum, name })
    }
}

impl Arrived {
    /// Leaves it in `dir`, and then what is asked for: that is what starts
    /// the program that is root, and all else has to be there then. It is
    /// emptied first, so there is never more than one release in it. Answers
    /// with where it is.
    ///
    /// # Errors
    /// Why it is not there.
    pub fn leave(&self, dir: &Path, request: &Request) -> Result<PathBuf, Reason> {
        let put = || {
            std::fs::create_dir_all(dir)?;
            let spool = Folder::open(dir)?.make(SPOOL)?;
            for file in std::fs::read_dir(dir.join(SPOOL))?.flatten() {
                match file.file_name().to_str() {
                    Some(CHANGES | READY) => {}
                    Some(name) if file.file_type()?.is_dir() => std::fs::remove_dir_all(dir.join(SPOOL).join(name))?,
                    name => name.map_or(Ok(()), |name| spool.remove(name))?,
                }
            }
            Ok::<_, std::io::Error>(spool)
        };
        let full = |_| Reason::Install;
        let spool = put().map_err(full)?;
        let most = self.archive.len() as u64;
        let mut is_it = true;
        let archive =
            |to: &mut std::fs::File| copy_if_it_is(&self.sum, &self.archive[..], most, to).inspect_err(|_| is_it = false);
        spool.put(&self.name, PRIVATE, archive).map_err(|_| if is_it { Reason::Install } else { Reason::Checksum })?;
        spool.put(LIST, PRIVATE, |to| to.write_all(&self.list)).map_err(full)?;
        spool.put(SIGNATURE, PRIVATE, |to| to.write_all(&self.signature)).map_err(full)?;
        spool.put_facts(REQUEST, request, PRIVATE).map_err(full)?;
        Ok(dir.join(SPOOL))
    }
}

impl Control {
    /// Whether an upgrade is under way, here or there.
    fn is_replacing(&self, hand: &Hand) -> bool {
        let is_going = |one: &Upgrade| !one.phase.is_over();
        hand.own.as_ref().is_some_and(is_going)
            || told(&self.env().updates).0.is_some_and(|one| is_going(&one) && now() - one.started_at < DEAD)
    }

    /// Begins to install the newest release, which is the one that was named.
    /// What becomes of it is part of [`Control::update_status`].
    ///
    /// # Errors
    /// When it cannot be installed, or is not the newest, or one is being
    /// installed.
    pub fn install_release(&self, version: &str, note: Note) -> Result<()> {
        self.begin_install(version, &note.who, false)?;
        self.note(Note { details: format!("upgrade to {version} requested"), ..note });
        Ok(())
    }

    fn begin_install(&self, named: &str, by: &str, automatic: bool) -> Result<()> {
        let env = &self.env().updates;
        if blocker(env) != UpgradeBlocker::Unspecified {
            return Err(blocked());
        }
        let status = self.update_status();
        let version = Version::read(named).map(|version| version.to_string());
        let is_offered = status.update_available && status.signature == UpdateSignature::Verified;
        let Some(version) = version.filter(|version| is_offered && *version == status.latest_version) else {
            return Err(Error::new(*NOT_READY, "that is not the release that was found last; check for updates again"));
        };
        let requested_by = shown_name(by);
        self.renewal.installs.with(|hand| {
            if self.is_replacing(hand) {
                return Err(busy());
            }
            let begun = Upgrade::begun(Phase::Downloading, &version, &env.running, now());
            hand.own = Some(Upgrade { requested_by: requested_by.clone(), automatic, ..begun });
            hand.next = Some(Request { version: version.clone(), requested_by, automatic, rollback: false });
            Ok(())
        })?;
        self.log(Level::Info, "a release is to be installed", &[("release", &version), ("automatic", &automatic)]);
        Ok(())
    }

    /// Asks for the release before, which is the one that was named.
    ///
    /// # Errors
    /// When there is none, or it is another, or it could not use the
    /// database, or an upgrade is under way.
    pub fn roll_back(&self, version: &str, note: Note) -> Result<()> {
        let env = &self.env().updates;
        if !is_helped(env) {
            return Err(blocked());
        }
        let (_, history) = told(env);
        let (to, needs_restore) = self.way_back(&history);
        if to.is_empty() || !is_same(&to, version) {
            return Err(Error::new(*NOT_READY, "there is no such release to roll back to"));
        }
        if needs_restore {
            let why = "the release before cannot use the database as it is now; run `sudo gateon upgrade --rollback \
                       --restore-database` on the host";
            return Err(Error::new(*NOT_READY, why));
        }
        let requested_by = shown_name(&note.who);
        self.renewal.installs.with(|hand| {
            if self.is_replacing(hand) {
                return Err(busy());
            }
            let request = Request { version: to.clone(), requested_by: requested_by.clone(), automatic: false, rollback: true };
            Folder::open(&self.env().data_dir)?.make(SPOOL)?.put_facts(REQUEST, &request, PRIVATE)?;
            let begun = Upgrade::begun(Phase::Requested, &env.running, &to, now());
            hand.own = Some(Upgrade { requested_by, reason: Some(Reason::Requested), ..begun });
            hand.asked = Some(Instant::now());
            Ok(())
        })?;
        self.log(Level::Info, "the release before is to come back", &[("release", &to)]);
        self.note(Note { details: format!("rollback to {to} requested"), ..note });
        Ok(())
    }

    /// The release that can come back, and whether that takes its database.
    fn way_back(&self, history: &[Upgrade]) -> (String, bool) {
        let env = &self.env().updates;
        let Some(to) = previous(history, &env.running).filter(|_| is_helped(env)) else { return <_>::default() };
        let spool = Folder::open(&self.env().data_dir).and_then(|data| data.within(SPOOL));
        let changes = spool.and_then(|spool| spool.facts::<Changes>(CHANGES)).ok();
        let is_changed = changes.is_some_and(|changes| is_same(&changes.version, &env.running) && !changes.suit(to));
        (to.to_owned(), is_changed)
    }

    /// The upgrade in hand, or the last one. What the program that is root
    /// says of it counts as soon as it has it.
    fn at_hand(&self, told: Option<Upgrade>) -> Option<Upgrade> {
        self.renewal.installs.with(|hand| {
            let Some(own) = &hand.own else { return told };
            if told.as_ref().is_some_and(|told| told.target == own.target && told.started_at >= own.started_at) {
                hand.own = None;
                return told;
            }
            if own.phase == Phase::Requested && hand.asked.is_some_and(|at| at.elapsed() > GRACE) {
                // Or whoever makes that program run next week would have
                // what nobody waits for any more.
                let spool = Folder::open(&self.env().data_dir).and_then(|data| data.within(SPOOL));
                let _ = spool.and_then(|spool| spool.remove(REQUEST));
                hand.refuse(Reason::Helper);
            }
            hand.own.clone()
        })
    }

    /// What is known of upgrades.
    pub(super) fn upgrade_status(&self, automatic: &Automatic) -> UpgradeStatus {
        let env = &self.env().updates;
        let (now, history) = told(env);
        let (rollback_version, rollback_needs_restore) = self.way_back(&history);
        UpgradeStatus {
            blocker: blocker(env),
            current: self.at_hand(now).map(|one| one.record()),
            history: history.iter().map(Upgrade::record).collect(),
            auto_install: automatic.is_on,
            auto_install_by_env: automatic.is_pinned,
            auto_install_scope: automatic.scope,
            window_start: written(automatic.window.0),
            window_end: written(automatic.window.1),
            rollback_version,
            rollback_needs_restore,
        }
    }

    /// Fetches what was asked for, and begins what nobody has to ask for when
    /// it is time.
    pub async fn tend_installs(self: &Arc<Self>) {
        if self.renewal.installs.with(|hand| hand.looked.is_none_or(|at| at.elapsed() >= LOOKED.0)) {
            self.renewal.installs.with(|hand| hand.looked = Some(Instant::now()));
            let here = Zoned::now();
            let minute = u32::from(here.hour().unsigned_abs()) * 60 + u32::from(here.minute().unsigned_abs());
            self.install_if_it_is_time(minute);
        }
        let Some(request) = self.renewal.installs.with(|hand| hand.next.take()) else { return };
        let done = self.hand_over(request).await;
        if let Err(why) = done {
            self.log(Level::Warn, "a release could not be handed over to be installed", &[("why", &format!("{why:?}"))]);
        }
        self.renewal.installs.with(|hand| match done {
            Ok(()) => {
                hand.own.iter_mut().for_each(|own| own.phase = Phase::Requested);
                hand.asked = Some(Instant::now());
            }
            Err(why) => hand.refuse(why),
        });
    }

    async fn hand_over(self: &Arc<Self>, request: Request) -> Result<(), Reason> {
        let (source, env) = (self.update_status().source_url, &self.env().updates);
        let version = Version::read(&request.version).ok_or(Reason::Malformed)?;
        let arrived = Release { source: &source, version, keys: &env.keys, machine: MACHINE }.fetch().await?;
        let left = self.run(move |control| Ok(arrived.leave(&control.env().data_dir, &request).map(drop))).await;
        left.unwrap_or(Err(Reason::Install))
    }

    fn install_if_it_is_time(&self, minute: u32) {
        let (env, status) = (&self.env().updates, self.update_status());
        let automatic = self.automatic();
        let versions = Version::read(&env.running).zip(Version::read(&status.latest_version));
        let is_time = automatic.is_on
            && is_within(automatic.window, minute)
            && versions.is_some_and(|(running, latest)| may_go(automatic.scope, running, latest))
            && self.renewal.installs.with(|hand| hand.missed.is_none_or(|at| at.elapsed() >= LOOKED.1));
        // One that went wrong is not tried again night after night.
        let went_wrong = |one: &Upgrade| one.target == status.latest_version && one.phase != Phase::Succeeded;
        if is_time && !told(env).1.iter().any(went_wrong) {
            // What keeps it from being done the dashboard says.
            let _ = self.begin_install(&status.latest_version, "", true);
        }
    }
}

#[cfg(test)]
#[path = "install_tests.rs"]
mod tests;
