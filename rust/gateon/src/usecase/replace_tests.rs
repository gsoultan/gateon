// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Replacing a release, with a gateway whose program says how it behaves.

use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::PermissionsExt;

use aws_lc_rs::digest::{SHA256, digest};

use super::*;
use crate::data::package::tests::{packed, program};
use crate::domain::release::tests::signed;
use crate::domain::upgrade::{Awaited, Changed};
use crate::scratch;

const OLD: &str = "1.0.0";
const NEW: &str = "1.1.0";

/// A service manager that starts what the program says: its release, and
/// what it does then.
#[derive(Debug)]
struct Fake {
    dir: PathBuf,
    /// Each that was started, and what it was told of copies.
    started: RefCell<Vec<(String, bool)>>,
}

impl Fake {
    fn start(&self) -> Result<()> {
        let program = fs::read(self.dir.join("bin/gateon"))?;
        let says = String::from_utf8_lossy(program.get(20..).unwrap_or_default()).into_owned();
        let (release, does) = says.split_once(' ').unwrap_or_default();
        let state = Folder::open(&self.dir.join("state"))?;
        let awaited: Awaited = state.facts(STATUS)?;
        self.started.borrow_mut().push((release.to_owned(), awaited.restore_database == Some(true)));
        let spool = Folder::open(&self.dir.join("data"))?.make(SPOOL)?;
        let changed = |dialect: &str, backup: &str, with: &str, done| {
            let run = Changed { dialect: dialect.into(), database: "a.db".into(), backup: backup.into(), done };
            let changes = Changes { version: release.into(), compatible_with: with.into(), runs: vec![run] };
            spool.put_facts(CHANGES, &changes, PRIVATE)
        };
        match does.split(' ').next_back() {
            Some("copied") => changed("sqlite", "a.bak", "", true)?,
            Some("changed") => changed("postgres", "a.dump", "", true)?,
            Some("suits") => changed("postgres", "", OLD, true)?,
            Some("copying") => changed("sqlite", "a.bak", "", false)?,
            _ => {}
        }
        let ready = |nonce: &str| Ready { version: release.into(), nonce: nonce.into() };
        match does.split(' ').next() {
            Some("good") => spool.put_facts(READY, &ready(awaited.nonce_of(release).unwrap_or_default()), PRIVATE)?,
            Some("lies") => spool.put_facts(READY, &ready("guess"), PRIVATE)?,
            _ => {}
        }
        Ok(())
    }
}

impl Keeper for Fake {
    async fn restart(&self) -> Result<()> {
        self.start()
    }

    async fn starts(&self) -> u32 {
        let program = fs::read(self.dir.join("bin/gateon")).unwrap_or_default();
        if program.ends_with(b"falls") { STARTS } else { 0 }
    }
}

struct Host {
    dir: scratch::Dir,
    site: Site<Fake>,
}

/// What a release has in its archive, and who vouches for it.
fn release(version: &str, does: &str) -> Result<(Vec<u8>, String)> {
    let name = format!("gateon_{version}_linux_amd64");
    let content = program("amd64", &format!("{version} {does}"));
    let archive = packed(&[(b'0', "README", b"x"), (b'0', &format!("{name}/gateon"), &content)])?;
    let sum = HEXLOWER.encode(digest(&SHA256, &archive).as_ref());
    Ok((archive, format!("{sum}  {name}.tar.gz\n")))
}

impl Host {
    /// One with the old release, which behaves like this.
    fn new(does: &str) -> Result<Self> {
        let dir = scratch::Dir::new()?;
        for name in ["bin", "data", "data/upgrade", "state"] {
            fs::create_dir(dir.path().join(name))?;
        }
        fs::write(dir.path().join("bin/gateon"), program("amd64", &format!("{OLD} {does}")))?;
        let (key, _) = signed(b"")?;
        let site = Site {
            running: OLD.into(),
            program: dir.path().join("bin/gateon"),
            data: dir.path().join("data"),
            release: None,
            state: dir.path().join("state"),
            keys: vec![key],
            keeper: Fake { dir: dir.path().to_owned(), started: RefCell::default() },
            machine: "amd64",
            patience: (Duration::from_millis(60), Duration::from_millis(2)),
            may_go_back: false,
            log: Logger::default(),
        };
        Ok(Self { dir, site })
    }

    fn at(&self, path: &str) -> PathBuf {
        self.dir.path().join(path)
    }

    fn ask(&self, version: &str, rollback: bool) -> Result<()> {
        let request = Request { version: version.into(), requested_by: "ann\n".into(), automatic: false, rollback };
        Ok(Folder::open(&self.at("data/upgrade"))?.put_facts(REQUEST, &request, PRIVATE)?)
    }

    /// Leaves a release as the gateway does.
    fn leave(&self, version: &str, does: &str) -> Result<()> {
        let (archive, list) = release(version, does)?;
        let (_, signature) = signed(list.as_bytes())?;
        fs::write(self.at(&format!("data/upgrade/gateon_{version}_linux_amd64.tar.gz")), archive)?;
        fs::write(self.at("data/upgrade/checksums.txt"), list)?;
        fs::write(self.at("data/upgrade/checksums.txt.sig"), signature)?;
        self.ask(version, false)
    }

    fn serve(&self) -> Result<Upgrade> {
        kinetio::block_on(self.site.serve())?.ok_or_else(|| Error::internal_msg("nothing was asked for"))
    }

    fn upgrade(&self, does: &str) -> Result<Upgrade> {
        self.leave(NEW, does)?;
        self.serve()
    }

    /// The release that is installed.
    fn installed(&self) -> Result<String> {
        let program = fs::read(self.at("bin/gateon"))?;
        let says = String::from_utf8_lossy(program.get(20..).unwrap_or_default()).into_owned();
        Ok(says.split(' ').next().unwrap_or_default().to_owned())
    }

    fn started(&self) -> Vec<String> {
        self.site.keeper.started.borrow().iter().map(|(release, _)| release.clone()).collect()
    }

    fn history(&self) -> Result<Vec<Upgrade>> {
        Ok(Folder::open(&self.at("state"))?.facts(HISTORY)?)
    }

    fn files(&self, dir: &str) -> Result<Vec<String>> {
        let mut names: Vec<String> =
            fs::read_dir(self.at(dir))?.flatten().map(|file| file.file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        Ok(names)
    }
}

#[test]
fn a_signed_release_takes_the_place_of_the_old_one() -> Result<()> {
    let host = Host::new("good")?;
    assert!(kinetio::block_on(host.site.serve())?.is_none());
    let done = host.upgrade("good")?;
    assert_eq!((done.phase, done.reason, done.requested_by.as_str()), (Phase::Succeeded, None, "ann"));
    assert_eq!((done.target.as_str(), done.previous.as_str(), done.nonce.as_ref()), (NEW, OLD, None));
    assert_eq!((host.installed()?, host.started()), (NEW.to_owned(), vec![NEW.to_owned()]));
    assert_eq!(fs::metadata(host.at("bin/gateon"))?.permissions().mode() & 0o777, 0o755);
    // All that is left is the old program and what was done.
    assert_eq!((host.files("bin")?, host.files("data/upgrade")?), (vec!["gateon".to_owned()], vec![]));
    assert_eq!(host.files("state")?, ["history.json", "lock", "previous-gateon", "status.json"]);
    assert_eq!(fs::metadata(host.at("state/status.json"))?.permissions().mode() & 0o777, 0o644);
    assert_eq!(host.history()?, [done]);
    // It is asked for once.
    assert!(kinetio::block_on(host.site.serve())?.is_none());
    Ok(())
}

#[test]
fn what_nobody_vouches_for_changes_nothing() -> Result<()> {
    type Spoil = fn(&Host) -> Result<()>;
    let other = |name: &str| format!("data/upgrade/{name}");
    let spoils: [(Reason, Spoil); 8] = [
        (Reason::Signature, |host| Ok(fs::write(host.at("data/upgrade/checksums.txt.sig"), "bm8=")?)),
        (Reason::Signature, |host| Ok(fs::remove_file(host.at("data/upgrade/checksums.txt.sig"))?)),
        (Reason::Signature, |host| {
            let (_, list) = release(NEW, "good ")?;
            Ok(fs::write(host.at("data/upgrade/checksums.txt"), list)?)
        }),
        (Reason::Malformed, |host| Ok(fs::remove_file(host.at("data/upgrade/checksums.txt"))?)),
        (Reason::Checksum, |host| {
            let (archive, _) = release(NEW, "good ")?;
            Ok(fs::write(host.at("data/upgrade/gateon_1.1.0_linux_amd64.tar.gz"), archive)?)
        }),
        (Reason::Malformed, |host| host.ask("1.2.0", false)),
        (Reason::Malformed, |host| host.ask("../../etc/passwd", false)),
        // An old release, and its holes, are signed too.
        (Reason::NotNewer, |host| host.leave("0.9.0", "good")),
    ];
    for (why, spoil) in spoils {
        let host = Host::new("good")?;
        host.leave(NEW, "good")?;
        spoil(&host)?;
        let done = host.serve()?;
        assert_eq!((done.phase, done.reason), (Phase::Refused, Some(why)));
        assert_eq!((host.installed()?, host.started(), host.files("bin")?.len()), (OLD.to_owned(), vec![], 1), "{why:?}");
        assert!(!host.at(&other("request.json")).exists() && host.site.kept().is_none());
    }
    let mut host = Host::new("good")?;
    host.site.keys.clear();
    assert_eq!(host.upgrade("good")?.reason, Some(Reason::NoKey));
    Ok(())
}

#[test]
fn a_signed_archive_has_to_hold_a_program_for_this_machine() -> Result<()> {
    for (content, path) in [
        (program("arm64", "1.1.0 good"), "gateon_1.1.0_linux_amd64/gateon"),
        (b"#!/bin/sh\nexit 0 # and no program".to_vec(), "gateon_1.1.0_linux_amd64/gateon"),
        (program("amd64", "1.1.0 good"), "gateon_1.1.0_linux_arm64/gateon"),
    ] {
        let host = Host::new("good")?;
        host.leave(NEW, "good")?;
        let archive = packed(&[(b'0', path, &content)])?;
        let list = format!("{}  gateon_1.1.0_linux_amd64.tar.gz\n", HEXLOWER.encode(digest(&SHA256, &archive).as_ref()));
        fs::write(host.at("data/upgrade/gateon_1.1.0_linux_amd64.tar.gz"), archive)?;
        fs::write(host.at("data/upgrade/checksums.txt.sig"), signed(list.as_bytes())?.1)?;
        fs::write(host.at("data/upgrade/checksums.txt"), list)?;
        let done = host.serve()?;
        assert_eq!((done.phase, done.reason), (Phase::Refused, Some(Reason::Malformed)));
        assert_eq!((host.installed()?, host.files("bin")?), (OLD.to_owned(), vec!["gateon".to_owned()]));
    }
    Ok(())
}

#[test]
fn a_link_in_the_gateways_directory_leads_root_nowhere() -> Result<()> {
    let host = Host::new("good")?;
    host.leave(NEW, "good")?;
    let (real, link) = (host.at("list"), host.at("data/upgrade/checksums.txt"));
    fs::rename(&link, &real)?;
    std::os::unix::fs::symlink(&real, &link)?;
    assert_eq!(host.serve()?.reason, Some(Reason::Malformed));
    assert!(real.exists());
    Ok(())
}

#[test]
fn a_release_that_does_not_come_up_goes() -> Result<()> {
    for (does, copied, kept) in [
        ("mute", false, false),
        ("lies", false, false),
        ("falls", false, false),
        ("mute copied", true, false),
        ("mute suits", false, true),
    ] {
        let host = Host::new("good")?;
        let done = host.upgrade(does)?;
        assert_eq!((done.phase, done.reason), (Phase::RolledBack, Some(Reason::NotReady)), "{does}");
        assert_eq!((done.restore_database, done.database_kept), (copied, kept), "{does}");
        assert_eq!(host.installed()?, OLD, "{does}");
        assert_eq!(*host.site.keeper.started.borrow(), [(NEW.to_owned(), false), (OLD.to_owned(), copied)], "{does}");
        // There is nothing before the one that is back.
        assert!(host.site.kept().is_none());
    }
    Ok(())
}

#[test]
fn the_release_before_does_not_come_back_to_a_database_it_cannot_use() -> Result<()> {
    let host = Host::new("good")?;
    let done = host.upgrade("mute changed")?;
    assert_eq!((done.phase, done.reason), (Phase::Failed, Some(Reason::Migrated)));
    assert_eq!((host.installed()?, host.started()), (NEW.to_owned(), vec![NEW.to_owned()]));
    Ok(())
}

#[test]
fn a_copy_that_nobody_confirmed_is_not_told_of() -> Result<()> {
    let host = Host::new("mute")?;
    let done = host.upgrade("mute copied")?;
    assert_eq!((done.phase, done.restore_database, host.installed()?), (Phase::RolledBack, false, OLD.to_owned()));
    Ok(())
}

#[test]
fn a_gateway_that_is_still_copying_is_waited_for() -> Result<()> {
    let host = Host::new("good")?;
    host.leave(NEW, "mute copying")?;
    let begun = Instant::now();
    let spool = host.at("data");
    let done = kinetio::block_on(async {
        let finishes = async {
            // Far longer than one that says nothing is given.
            sleep(Duration::from_millis(300)).await;
            let status: Awaited = Folder::open(&host.at("state"))?.facts(STATUS)?;
            let nonce = status.nonce_of(NEW).unwrap_or_default().to_owned();
            Folder::open(&spool)?.within(SPOOL)?.put_facts(READY, &Ready { version: NEW.into(), nonce }, PRIVATE)?;
            Ok::<(), Error>(())
        };
        let (done, finished) = kinetio::future::join(host.site.serve(), finishes).await;
        finished.and(done)
    })?;
    assert_eq!(done.map(|done| done.phase), Some(Phase::Succeeded));
    assert!(begun.elapsed() >= Duration::from_millis(300));
    Ok(())
}

/// A host on which the new release was installed, and what it then is.
fn upgraded(old: &str, does: &str) -> Result<Host> {
    let mut host = Host::new(old)?;
    let done = host.upgrade(does)?;
    assert_eq!(done.phase, Phase::Succeeded);
    host.site.running = NEW.into();
    host.site.keeper.started.borrow_mut().clear();
    Ok(host)
}

#[test]
fn the_release_before_comes_back_when_somebody_wants_it() -> Result<()> {
    let mut host = upgraded("good", "good suits")?;
    assert_eq!(host.site.kept().as_deref(), Some(OLD));
    host.ask(OLD, true)?;
    let done = host.serve()?;
    assert_eq!((done.phase, done.reason), (Phase::RolledBack, Some(Reason::Requested)));
    assert_eq!((done.target.as_str(), done.previous.as_str(), host.installed()?), (NEW, OLD, OLD.to_owned()));
    // What was written since is still there.
    assert_eq!((done.restore_database, done.requested_by.as_str()), (false, "ann"));
    assert!(!host.at("state/replaced-gateon").exists());
    // Once.
    host.site.running = OLD.into();
    host.ask("", true)?;
    assert_eq!(host.serve()?.reason, Some(Reason::NoPrevious));
    Ok(())
}

#[test]
fn a_rollback_that_cannot_be_is_refused() -> Result<()> {
    // Another than they were shown.
    let host = upgraded("good", "good")?;
    host.ask("0.9.0", true)?;
    assert_eq!(host.serve()?.reason, Some(Reason::NoPrevious));
    // Or its program is gone.
    fs::remove_file(host.at("state/previous-gateon"))?;
    host.ask(OLD, true)?;
    assert_eq!(host.serve()?.reason, Some(Reason::NoPrevious));
    // A request cannot say that a database goes back; root can.
    let host = upgraded("good", "good copied")?;
    host.ask(OLD, true)?;
    assert_eq!(host.serve()?.reason, Some(Reason::NeedsRestore));
    assert_eq!((host.installed()?, host.started().len()), (NEW.to_owned(), 0));
    let done = kinetio::block_on(host.site.go_back(Wish { restore: true, ..Wish::default() }))?;
    assert_eq!((done.phase, done.restore_database, host.installed()?), (Phase::RolledBack, true, OLD.to_owned()));
    assert_eq!(*host.site.keeper.started.borrow(), [(OLD.to_owned(), true)]);
    // But not where there is no copy.
    let host = upgraded("good", "good changed")?;
    let done = kinetio::block_on(host.site.go_back(Wish { restore: true, ..Wish::default() }))?;
    assert_eq!((done.reason, host.installed()?), (Some(Reason::NeedsRestore), NEW.to_owned()));
    Ok(())
}

#[test]
fn a_rollback_leaves_nobody_worse_off() -> Result<()> {
    let host = upgraded("mute", "good")?;
    host.ask(OLD, true)?;
    let done = host.serve()?;
    assert_eq!((done.phase, done.reason), (Phase::Failed, Some(Reason::PreviousNotReady)));
    assert_eq!((host.installed()?, host.started()), (NEW.to_owned(), vec![OLD.to_owned(), NEW.to_owned()]));
    Ok(())
}

#[test]
fn root_may_install_an_older_release_from_a_directory_of_its_own() -> Result<()> {
    let mut host = Host::new("good")?;
    host.leave("0.9.0", "good")?;
    fs::rename(host.at("data/upgrade"), host.at("own"))?;
    (host.site.release, host.site.may_go_back) = (Some(host.at("own")), true);
    assert_eq!((host.serve()?.phase, host.installed()?), (Phase::Succeeded, "0.9.0".to_owned()));
    Ok(())
}

#[test]
fn two_are_not_at_work_at_once() -> Result<()> {
    let host = Host::new("good")?;
    host.leave(NEW, "good")?;
    let work = Work::begin(&host.site)?;
    assert!(kinetio::block_on(host.site.serve()).is_err_and(|e| e.code == Code::CONFLICT));
    drop(work);
    assert_eq!(host.serve()?.phase, Phase::Succeeded);
    Ok(())
}

#[test]
fn what_was_done_is_remembered_for_a_while() -> Result<()> {
    let host = Host::new("good")?;
    for _ in 0..REMEMBERED + 2 {
        host.ask("1.9.9", false)?;
        host.serve()?;
    }
    assert_eq!(host.history()?.len(), REMEMBERED);
    Ok(())
}
