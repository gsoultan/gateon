// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The program that is root, and puts one release in the place of another.
//!
//! It believes nothing that the gateway wrote but what somebody we believe has
//! signed: the gateway takes what strangers send it, and whoever got hold of
//! it must not become root by it. What a gateway says of itself, that it is
//! there and what it did to its databases, decides only whether the release
//! before comes back.

use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use beerus::{Code, Error, Logger, Result};
use data_encoding::HEXLOWER;
use kinetio::time::sleep;
use nix::fcntl::{Flock, FlockArg};

use super::accounts::now;
use crate::data::folder::{Folder, PRIVATE, PROGRAM, PUBLIC, copy};
use crate::data::package::{copy_if_it_is, is_program, unpack};
use crate::data::systemd::Systemd;
use crate::domain::release::{MOST_LIST, MOST_SIGNATURE, Version};
use crate::domain::secret;
use crate::domain::upgrade::{
    CHANGES, Changes, HISTORY, LIST, Phase, READY, REMEMBERED, REQUEST, Ready, Reason, Request, SIGNATURE, SPOOL, STATUS,
    Upgrade, is_same, previous, shown_name, vouched,
};

/// The largest archive, and the largest program in one.
pub const MOST: (usize, u64) = (128 * 1024 * 1024, 512 * 1024 * 1024);
/// How often the service manager may start the gateway again before it is
/// taken for one that cannot start.
const STARTS: u32 = 3;
/// How long a copy of a database and its migration are waited for. That it is
/// slow is no failure, and it must not keep the gateway down for ever.
const MIGRATING: Duration = Duration::from_secs(15 * 60);

/// The program that an upgrade replaced.
const PREVIOUS: &str = "previous-gateon";
/// The one that a rollback replaced, until the one before is there.
const REPLACED: &str = "replaced-gateon";
/// The archive, where nobody else can write in it.
const ARCHIVE: &str = "staged.tar.gz";
const LOCK: &str = "lock";

/// What keeps the gateway running.
pub trait Keeper {
    /// Ends the gateway and starts it again, in one go.
    fn restart(&self) -> impl Future<Output = Result<()>>;
    /// How often it was started again by itself since then.
    fn starts(&self) -> impl Future<Output = u32>;
}

impl Keeper for Systemd {
    async fn restart(&self) -> Result<()> {
        self.restart().await
    }

    async fn starts(&self) -> u32 {
        self.starts().await
    }
}

/// What is to be done where. Nothing of it is the gateway's word.
#[derive(Clone, Debug)]
pub struct Site<K> {
    /// The release that is installed: the one this program is of.
    pub running: String,
    /// The program to replace.
    pub program: PathBuf,
    /// The gateway's own directory.
    pub data: PathBuf,
    /// Where the release is, if the gateway has not left one.
    pub release: Option<PathBuf>,
    /// The directory of this program.
    pub state: PathBuf,
    /// Who is believed.
    pub keys: Vec<Vec<u8>>,
    /// Who starts the gateway again.
    pub keeper: K,
    /// The kind of machine.
    pub machine: &'static str,
    /// How long a gateway may take until it is there, and how often it is
    /// looked.
    pub patience: (Duration, Duration),
    /// Whether an older release may be installed. No request can say so.
    pub may_go_back: bool,
    /// Who is told.
    pub log: Logger,
}

/// A rollback that somebody asks for.
#[derive(Clone, Debug, Default)]
pub struct Wish {
    /// The release they were shown, if they were shown one.
    pub to: String,
    /// Who they are.
    pub by: String,
    /// Whether the databases go back too, and what was written since is set
    /// aside. No request can say so.
    pub restore: bool,
}

/// How it can fail before anything is done.
fn failed(what: &str, e: &io::Error) -> Error {
    Error::internal_msg(format!("{what}: {e}"))
}

/// Somebody at work, who is alone.
struct Work<'a, K> {
    site: &'a Site<K>,
    /// Where the release is.
    release: Option<Folder>,
    state: Folder,
    /// Where the program is, and what it is called.
    programs: Folder,
    program: String,
    now: Upgrade,
    _alone: Flock<File>,
}

impl<K: Keeper> Site<K> {
    /// Does what the gateway has asked for. `None` when it asked for nothing.
    ///
    /// # Errors
    /// When nothing could be done, nor told.
    pub async fn serve(&self) -> Result<Option<Upgrade>> {
        let mut work = Work::begin(self)?;
        let Some(asked) = work.take_request()? else { return Ok(None) };
        if asked.rollback {
            return Ok(Some(work.go_back(Wish { to: asked.version, by: asked.requested_by, restore: false }).await));
        }
        work.now = Upgrade {
            requested_by: shown_name(&asked.requested_by),
            automatic: asked.automatic,
            ..Upgrade::begun(Phase::Installing, &asked.version, &self.running, now())
        };
        work.tell();
        Ok(Some(match work.prepare() {
            Ok(()) => work.install().await,
            Err((why, e)) => work.end(Phase::Refused, Some(why), Some(&e)),
        }))
    }

    /// Puts the release before back.
    ///
    /// # Errors
    /// When nothing could be done, nor told.
    pub async fn go_back(&self, wish: Wish) -> Result<Upgrade> {
        Ok(Work::begin(self)?.go_back(wish).await)
    }

    /// The release that can be put back, if there is one.
    pub fn kept(&self) -> Option<String> {
        let state = Folder::open(&self.state).ok()?;
        let history: Vec<Upgrade> = state.facts(HISTORY).ok()?;
        previous(&history, &self.running).filter(|_| state.has(PREVIOUS)).map(str::to_owned)
    }
}

/// What was refused, and why.
type Refused = (Reason, io::Error);

fn because(why: Reason) -> impl Fn(io::Error) -> Refused {
    move |e| (why, e)
}

impl<'a, K: Keeper> Work<'a, K> {
    fn begin(site: &'a Site<K>) -> Result<Self> {
        std::fs::create_dir_all(&site.state).map_err(|e| failed("the directory of the upgrades", &e))?;
        let lock = OpenOptions::new().write(true).create(true).truncate(false).open(site.state.join(LOCK))?;
        let alone = Flock::lock(lock, FlockArg::LockExclusiveNonblock)
            .map_err(|_| Error::new(Code::CONFLICT, "another upgrade is being done"))?;
        let (dir, program) = (site.program.parent(), site.program.file_name().and_then(|name| name.to_str()));
        let (Some(dir), Some(program)) = (dir, program) else {
            return Err(Error::internal_msg("the program that is to be replaced has no name"));
        };
        let data = Folder::open(&site.data).map_err(|e| failed("the gateway's own directory", &e))?;
        Ok(Self {
            release: site.release.as_deref().map_or_else(|| data.within(SPOOL).ok(), |path: &Path| Folder::open(path).ok()),
            state: Folder::open(&site.state)?,
            programs: Folder::open(dir)?,
            program: program.to_owned(),
            now: Upgrade::begun(Phase::Installing, "", &site.running, now()),
            site,
            _alone: alone,
        })
    }

    /// Reads what is asked for, which is then no longer asked for: it is what
    /// starts this program, and would do so for ever.
    fn take_request(&self) -> Result<Option<Request>> {
        let Some(release) = &self.release else { return Ok(None) };
        let asked = release.facts::<Request>(REQUEST);
        release.remove(REQUEST).map_err(|e| failed("the request cannot be removed", &e))?;
        match asked {
            Ok(asked) => Ok(Some(asked)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(failed("the request cannot be read", &e)),
        }
    }

    /// Writes down how it stands. That it cannot be is no reason to stop: the
    /// program matters more than what is told of it.
    fn tell(&self) {
        if let Err(e) = self.state.put_facts(STATUS, &self.now, PUBLIC) {
            self.site.log.warn("how the upgrade stands cannot be written down", &[("err", &e)]);
        }
    }

    fn history(&self) -> Vec<Upgrade> {
        self.state.facts(HISTORY).unwrap_or_default()
    }

    /// It is over. What it needed is removed.
    fn end(&mut self, phase: Phase, reason: Option<Reason>, cause: Option<&io::Error>) -> Upgrade {
        let now = Upgrade { phase, reason, expect: None, nonce: None, finished_at: now(), ..self.now.clone() };
        self.now = now.clone();
        self.tell();
        let mut history = self.history();
        history.insert(0, now.clone());
        history.truncate(REMEMBERED);
        if let Err(e) = self.state.put_facts(HISTORY, &history, PUBLIC) {
            self.site.log.warn("what was done cannot be written down", &[("err", &e)]);
        }
        let archive = Version::read(&now.target).map(|version| version.archive(self.site.machine));
        let spool = self.spool();
        for (folder, name) in [
            (self.release.as_ref(), Some(LIST)),
            (self.release.as_ref(), Some(SIGNATURE)),
            (self.release.as_ref(), archive.as_deref()),
            (spool.as_ref(), Some(READY)),
            (Some(&self.state), Some(ARCHIVE)),
        ] {
            let _ = folder.zip(name).map(|(folder, name)| folder.remove(name));
        }
        if let Some(e) = cause {
            self.site.log.error("the upgrade went wrong", &[("release", &now.target), ("err", e)]);
        }
        now
    }

    /// The name the new program has until it takes the place of the old one.
    fn staged(&self) -> String {
        format!("{}.upgrade-new", self.program)
    }

    /// Checks the release, and lays its program next to the installed one.
    fn prepare(&self) -> Result<(), Refused> {
        let sum = self.sum()?;
        let version = Version::read(&self.now.target).unwrap_or_default();
        let (machine, staged) = (self.site.machine, self.staged());
        let release = self.release.as_ref().ok_or((Reason::Malformed, ErrorKind::NotFound.into()))?;
        let from = release.file(&version.archive(machine)).map_err(because(Reason::Checksum))?;
        // What is checked is a copy: the gateway could change its own after.
        let mut is_sound = true;
        self.state
            .put(ARCHIVE, PRIVATE, |to| copy_if_it_is(&sum, from, MOST.0 as u64, to).inspect_err(|_| is_sound = false))
            .map_err(|e| (if is_sound { Reason::Install } else { Reason::Checksum }, e))?;
        let archive = self.state.file(ARCHIVE).map_err(because(Reason::Install))?;
        let wanted = format!("gateon_{version}_linux_{machine}/gateon");
        let is_it = |name: &[u8]| name.strip_prefix(b"./").unwrap_or(name) == wanted.as_bytes();
        self.programs
            .put(&staged, PROGRAM, |to| {
                unpack(archive, is_it, MOST.1, to).inspect_err(|_| is_sound = false)?;
                to.seek(SeekFrom::Start(0))?;
                Ok(())
            })
            .map_err(|e| (if is_sound { Reason::Install } else { Reason::Malformed }, e))?;
        let program = self.programs.file(&staged).map_err(because(Reason::Install))?;
        is_program(&program, machine).map_err(|e| {
            let _ = self.programs.remove(&staged);
            (Reason::Malformed, e)
        })
    }

    /// The sum of the archive, from a signed list of the release that is asked
    /// for, which is newer than the installed one.
    fn sum(&self) -> Result<Vec<u8>, Refused> {
        let bad = |why: Reason, what: &str| (why, io::Error::other(what.to_owned()));
        let release = self.release.as_ref().ok_or_else(|| bad(Reason::Malformed, "there is no release"))?;
        let list = release.read(LIST, MOST_LIST as u64).map_err(because(Reason::Malformed))?;
        let signature = release.read(SIGNATURE, MOST_SIGNATURE as u64).map_err(because(Reason::Signature))?;
        let version = Version::read(&self.now.target).ok_or_else(|| bad(Reason::Malformed, "it is asked for no release"))?;
        let sum = vouched(&self.site.keys, &list, &signature, version, self.site.machine)
            .map_err(|why| bad(why, "nobody we believe vouches for this release"))?;
        // Somebody who signed an old release signed its holes too.
        let is_newer = Version::read(&self.site.running).is_some_and(|running| version > running);
        if is_newer || self.site.may_go_back {
            Ok(sum)
        } else {
            Err(bad(Reason::NotNewer, "it is not newer than what is installed"))
        }
    }

    /// Puts the new program in the place of the old one, and waits for it.
    async fn install(&mut self) -> Upgrade {
        let (staged, program) = (self.staged(), self.program.clone());
        let kept = copy((&self.programs, &program), (&self.state, PREVIOUS), PROGRAM, MOST.1);
        // What an earlier gateway said of its databases is not of this one.
        let cleared = self.spool().map_or(Ok(()), |spool| spool.remove(CHANGES));
        if let Err(e) = kept.and(cleared) {
            let _ = self.programs.remove(&staged);
            return self.end(Phase::Refused, Some(Reason::Install), Some(&e));
        }
        self.expect(Phase::Restarting, &self.now.target.clone());
        // The old gateway runs on from the file that had the name.
        if let Err(e) = self.programs.rename(&staged, &program) {
            let _ = self.programs.remove(&staged);
            return self.end(Phase::Refused, Some(Reason::Install), Some(&e));
        }
        if self.comes_up().await { self.end(Phase::Succeeded, None, None) } else { self.recover().await }
    }

    /// Says which gateway has to answer, and what. One answers only when it
    /// starts, and only for itself, so the one that runs yet does not.
    fn expect(&mut self, phase: Phase, release: &str) {
        let _ = self.spool().map(|spool| spool.remove(READY));
        // Without a number nobody can answer, and the one before comes back.
        let nonce = secret::random::<16>().ok().map(|random| HEXLOWER.encode(&random));
        self.now = Upgrade { phase, nonce, expect: Some(release.to_owned()), ..self.now.clone() };
        self.tell();
    }

    /// Starts the gateway again, and waits until it says that it is there.
    async fn comes_up(&self) -> bool {
        if let Err(e) = self.site.keeper.restart().await {
            self.site.log.warn("the gateway was not started as it should", &[("err", &e)]);
        }
        let (patience, pause) = self.site.patience;
        let begun = Instant::now();
        let mut until = begun + patience;
        loop {
            if self.has_answered() {
                return true;
            }
            if self.changes().is_some_and(|changes| changes.runs.iter().any(|run| !run.done)) {
                until = (Instant::now() + patience).min(begun + MIGRATING);
            }
            if Instant::now() >= until || self.site.keeper.starts().await >= STARTS {
                return false;
            }
            sleep(pause).await;
        }
    }

    fn has_answered(&self) -> bool {
        let said = self.spool().and_then(|spool| spool.facts::<Ready>(READY).ok());
        said.is_some_and(|said| {
            Some(&said.nonce) == self.now.nonce.as_ref() && self.now.expect.as_deref().is_some_and(|e| is_same(e, &said.version))
        })
    }

    /// The directory the gateway writes to us in, which may be new.
    fn spool(&self) -> Option<Folder> {
        Folder::open(&self.site.data).and_then(|data| data.within(SPOOL)).ok()
    }

    /// What the new gateway says it did to its databases.
    fn changes(&self) -> Option<Changes> {
        let changes: Changes = self.spool()?.facts(CHANGES).ok()?;
        Some(changes).filter(|changes| is_same(&changes.version, &self.now.target))
    }

    /// The new gateway is not there. The one before comes back, unless it
    /// could not use what the new one made of a database.
    async fn recover(&mut self) -> Upgrade {
        if let Some(changes) = self.changes().filter(|changes| !changes.runs.is_empty()) {
            let can_be_undone = changes.can_be_undone();
            if !can_be_undone && !changes.suit(&self.now.previous) {
                return self.end(Phase::Failed, Some(Reason::Migrated), None);
            }
            self.now.restore_database = changes.runs.iter().any(|run| run.is_restorable());
            self.now.database_kept = !can_be_undone;
        }
        self.expect(Phase::RollingBack, &self.now.previous.clone());
        if let Err(e) = self.put_back(PREVIOUS) {
            return self.end(Phase::Failed, Some(Reason::Install), Some(&e));
        }
        if !self.comes_up().await {
            // Nobody has said that the copy is back, so it is not told.
            self.now.restore_database = false;
            self.site
                .log
                .warn("the gateway before is in place and has not said that it is there", &[("release", &self.now.previous)]);
        }
        self.end(Phase::RolledBack, Some(Reason::NotReady), None)
    }

    /// Makes what was kept under this name the installed program.
    fn put_back(&self, kept: &str) -> io::Result<()> {
        copy((&self.state, kept), (&self.programs, &self.program), PROGRAM, MOST.1)
    }

    /// Puts the release before back because somebody wants it.
    async fn go_back(&mut self, wish: Wish) -> Upgrade {
        let running = &self.site.running;
        let to = previous(&self.history(), running).filter(|_| self.state.has(PREVIOUS)).map(str::to_owned);
        self.now = Upgrade {
            requested_by: shown_name(&wish.by),
            reason: Some(Reason::Requested),
            ..Upgrade::begun(Phase::RollingBack, running, to.as_deref().unwrap_or_default(), now())
        };
        let Some(to) = to.filter(|to| wish.to.is_empty() || is_same(to, &wish.to)) else {
            return self.end(Phase::Refused, Some(Reason::NoPrevious), None);
        };
        // A database is left as it is where the one before can use it: what
        // was written since is somebody's work.
        let changes = self.changes();
        let suits = changes.as_ref().is_none_or(|changes| changes.suit(&to));
        let can_be_undone = changes.as_ref().is_some_and(Changes::can_be_undone);
        let changed = changes.is_some_and(|changes| !changes.runs.is_empty());
        if changed && if wish.restore { !can_be_undone } else { !suits } {
            return self.end(Phase::Refused, Some(Reason::NeedsRestore), None);
        }
        if let Err(e) = copy((&self.programs, &self.program), (&self.state, REPLACED), PROGRAM, MOST.1) {
            return self.end(Phase::Refused, Some(Reason::Install), Some(&e));
        }
        self.now.restore_database = wish.restore && changed;
        self.expect(Phase::RollingBack, &to);
        let ended = match self.put_back(PREVIOUS) {
            Err(e) => {
                self.now.restore_database = false;
                self.end(Phase::Refused, Some(Reason::Install), Some(&e))
            }
            Ok(()) if self.comes_up().await => self.end(Phase::RolledBack, Some(Reason::Requested), None),
            Ok(()) => self.go_on().await,
        };
        let _ = self.state.remove(REPLACED);
        ended
    }

    /// The release before is not there. What ran is put back: to ask for a
    /// rollback must not leave a host worse off.
    async fn go_on(&mut self) -> Upgrade {
        self.now.restore_database = false;
        self.expect(Phase::Restarting, &self.now.target.clone());
        if let Err(e) = self.put_back(REPLACED) {
            return self.end(Phase::Failed, Some(Reason::Install), Some(&e));
        }
        if !self.comes_up().await {
            self.site
                .log
                .warn("the gateway is back in place and has not said that it is there", &[("release", &self.now.target)]);
        }
        self.end(Phase::Failed, Some(Reason::PreviousNotReady), None)
    }
}

#[cfg(test)]
#[path = "replace_tests.rs"]
mod tests;
