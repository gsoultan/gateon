// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the gateway does for an upgrade, and what it leaves to root.

use std::fs;

use aws_lc_rs::digest::{SHA256, digest};
use data_encoding::HEXLOWER;
use gateon_proto::v1::{UpgradePhase, UpgradeReason};

use super::*;
use crate::domain::release::tests::signed;
use crate::domain::upgrade::Changed;
use crate::scratch;
use crate::usecase::first_run_tests::{KEY, env};
use crate::usecase::probe_tests::{page, server};
use crate::usecase::trail::Note;

const OLD: &str = "1.0.0";
const NEW: &str = "1.1.0";
const ARCHIVE: &str = "a program";

struct Host {
    dir: scratch::Dir,
    control: Arc<Control>,
}

fn note() -> Note {
    Note {
        who: "ann".into(),
        ip: std::net::Ipv4Addr::LOCALHOST.into(),
        action: "install_update",
        resource: "global",
        details: String::new(),
    }
}

/// The list of a release, and its signature.
fn pages(version: &str, archive: &str) -> Result<[String; 2]> {
    let sum = HEXLOWER.encode(digest(&SHA256, archive.as_bytes()).as_ref());
    let list = format!("{sum}  gateon_{version}_linux_{MACHINE}.tar.gz\n");
    let signature = String::from_utf8_lossy(&signed(list.as_bytes())?.1).into_owned();
    Ok([page("", &list), page("", &signature)])
}

impl Host {
    /// One with systemd and the program that is root, whose source answers
    /// so.
    fn new(answers: &[String], change: impl FnOnce(&mut UpdatesEnv), more: &str) -> Result<Self> {
        let dir = scratch::Dir::new()?;
        for name in ["state", "data"] {
            fs::create_dir(dir.path().join(name))?;
        }
        fs::write(dir.path().join("watcher"), "")?;
        let mut env = env(dir.path())?;
        env.data_dir = dir.path().join("data");
        let source = format!("http://{}/r", server(answers)?.0);
        env.updates = UpdatesEnv {
            install: InstallKind::Systemd,
            running: OLD.into(),
            keys: vec![signed(b"")?.0],
            state: dir.path().join("state"),
            watcher: dir.path().join("watcher"),
            ..env.updates
        };
        change(&mut env.updates);
        fs::write(
            &env.files.global,
            format!(
                r#"{{"auth":{{"paseto_secret":"{KEY}"}},"audit":{{"enabled":true}},"update":{{"sourceUrl":"{source}"{more}}}}}"#
            ),
        )?;
        Ok(Self { control: Control::open(env)?, dir })
    }

    /// The same, which knows of a newer release and can fetch it.
    fn offered(more: &str) -> Result<Self> {
        let pages = pages(NEW, ARCHIVE)?;
        let host = Self::new(&[pages.as_slice(), &pages, &[page("", ARCHIVE)]].concat(), |_| {}, more)?;
        assert_eq!(kinetio::block_on(host.control.check_for_update()).as_deref(), Some(NEW));
        Ok(host)
    }

    fn tend(&self) {
        // Not for what is due by itself, which has a test of its own.
        self.control.renewal.installs.with(|hand| hand.looked = Some(Instant::now()));
        kinetio::block_on(self.control.tend_installs());
    }

    fn status(&self) -> UpgradeStatus {
        self.control.upgrade_status(&self.control.automatic())
    }

    fn phase(&self) -> (UpgradePhase, UpgradeReason) {
        self.status().current.map(|one| (one.phase, one.reason)).unwrap_or_default()
    }

    /// What is in the directory the two share.
    fn left(&self) -> Result<Vec<String>> {
        let Ok(dir) = fs::read_dir(self.dir.path().join("data").join(SPOOL)) else { return Ok(Vec::new()) };
        let mut names = Vec::new();
        for file in dir {
            names.push(file?.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    fn spool(&self) -> Result<Folder> {
        Ok(Folder::open(&self.dir.path().join("data"))?.make(SPOOL)?)
    }

    /// What the program that is root says.
    fn says(&self, name: &str, facts: &impl kinetio_http::json::ToJson) -> Result<()> {
        Ok(Folder::open(&self.dir.path().join("state"))?.put_facts(name, facts, PRIVATE)?)
    }
}

fn is_refused<T>(done: Result<T>, code: Code) -> bool {
    done.is_err_and(|e| e.code == code)
}

#[test]
fn a_release_that_somebody_wants_is_left_for_root() -> Result<()> {
    let host = Host::offered("")?;
    assert_eq!((host.status().blocker, host.status().current), (UpgradeBlocker::Unspecified, None));
    let spool = host.spool()?;
    for name in ["old.tar.gz", ".x.partial", CHANGES, REQUEST] {
        spool.put(name, PRIVATE, |file| file.write_all(b"{}"))?;
    }
    fs::create_dir_all(host.dir.path().join("data").join(SPOOL).join("dir/in"))?;
    host.control.install_release(NEW, note())?;
    assert_eq!(host.phase(), (UpgradePhase::Downloading, UpgradeReason::Unspecified));
    // One is enough, and it is not undone half way.
    assert!(is_refused(host.control.install_release(NEW, note()), *BUSY));
    host.tend();
    assert_eq!(host.phase().0, UpgradePhase::Requested);
    let archive = format!("gateon_{NEW}_linux_{MACHINE}.tar.gz");
    assert_eq!(host.left()?, [LIST, SIGNATURE, archive.as_str(), CHANGES, REQUEST]);
    assert_eq!(spool.read(&archive, 100)?, ARCHIVE.as_bytes());
    let request: Request = spool.facts(REQUEST)?;
    assert_eq!((request.version.as_str(), request.requested_by.as_str()), (NEW, "ann"));
    assert!(!request.rollback && !request.automatic);
    // What root says of it counts from then on, and what it said of another
    // before does not.
    let of = |target: &str, started_at| Upgrade { started_at, ..Upgrade::begun(Phase::Restarting, target, OLD, 0) };
    for (said, phase) in [
        (of(NEW, now() - 60), UpgradePhase::Requested),
        (of("1.0.9", now() + 1), UpgradePhase::Requested),
        (of(NEW, now() + 1), UpgradePhase::Restarting),
    ] {
        host.says(STATUS, &said)?;
        assert_eq!(host.phase().0, phase, "{said:?}");
    }
    assert!(is_refused(host.control.install_release(NEW, note()), *BUSY));
    // Unless root has died over it.
    host.says(STATUS, &of(NEW, now() - DEAD - 1))?;
    host.control.install_release(NEW, note())?;
    Ok(())
}

#[test]
fn a_release_that_is_not_what_was_signed_is_not_left() -> Result<()> {
    let good = pages(NEW, ARCHIVE)?;
    let other = pages("1.2.0", ARCHIVE)?;
    let none = page("", "no").replace("200 OK", "404 Not Found");
    let archive = page("", ARCHIVE);
    for (answers, reason) in [
        ([good[0].clone(), good[1].clone(), page("", "another")], UpgradeReason::Checksum),
        ([good[0].clone(), other[1].clone(), archive.clone()], UpgradeReason::Signature),
        ([good[0].clone(), none.clone(), archive.clone()], UpgradeReason::Signature),
        ([other[0].clone(), other[1].clone(), archive], UpgradeReason::Malformed),
        ([good[0].clone(), good[1].clone(), none.clone()], UpgradeReason::Download),
        ([none.clone(), none.clone(), none], UpgradeReason::Download),
    ] {
        let host = Host::new(&[good.as_slice(), &answers].concat(), |_| {}, "")?;
        kinetio::block_on(host.control.check_for_update());
        host.control.install_release(NEW, note())?;
        host.tend();
        assert_eq!(host.phase(), (UpgradePhase::Refused, reason));
        assert!(!host.left()?.contains(&REQUEST.to_owned()), "{reason:?}");
        // It is over, and may be tried again.
        host.control.install_release(NEW, note())?;
    }
    Ok(())
}

#[test]
fn only_the_release_that_was_found_is_installed_where_it_can_be() -> Result<()> {
    let host = Host::offered("")?;
    for version in ["", "1.0.9", "1.2.0", "new", OLD] {
        assert!(is_refused(host.control.install_release(version, note()), *NOT_READY), "{version}");
    }
    assert_eq!(host.status().current, None);
    type Change = fn(&mut UpdatesEnv);
    let blocked: [(Change, UpgradeBlocker); 4] = [
        (|env| env.install = InstallKind::Container, UpgradeBlocker::Orchestrated),
        (|env| env.running = "dev".into(), UpgradeBlocker::DevelopmentBuild),
        (|env| env.keys.clear(), UpgradeBlocker::NoKey),
        (|env| env.watcher = "/nowhere".into(), UpgradeBlocker::NoHelper),
    ];
    for (change, why) in blocked {
        let host = Host::new(&[], change, "")?;
        assert_eq!(host.status().blocker, why);
        assert!(is_refused(host.control.install_release(NEW, note()), *NOT_READY), "{why:?}");
    }
    Ok(())
}

#[test]
fn nobody_is_waited_for_who_never_comes() -> Result<()> {
    let host = Host::offered("")?;
    host.control.install_release(NEW, note())?;
    host.tend();
    assert_eq!(host.phase().0, UpgradePhase::Requested);
    host.control.renewal.installs.with(|hand| hand.asked = Instant::now().checked_sub(GRACE + Duration::from_secs(1)));
    assert_eq!(host.phase(), (UpgradePhase::Refused, UpgradeReason::Helper));
    assert!(!host.left()?.contains(&REQUEST.to_owned()));
    Ok(())
}

#[test]
fn the_release_before_comes_back_when_its_database_would_do() -> Result<()> {
    // It needs no key, and no newer release.
    let host = Host::new(&[], |env| env.keys.clear(), "")?;
    assert!(is_refused(host.control.roll_back("0.9.0", note()), *NOT_READY));
    host.says(HISTORY, &vec![Upgrade::begun(Phase::Succeeded, OLD, "0.9.0", 1)])?;
    let changed = |version: &str, with: &str| {
        let run = Changed { dialect: "sqlite".into(), database: "a".into(), backup: "b".into(), done: true };
        Changes { version: version.into(), compatible_with: with.into(), runs: vec![run] }
    };
    let spool = host.spool()?;
    for (changes, needs) in [(changed(OLD, ""), true), (changed(OLD, "0.9.0"), false), (changed("0.8.0", ""), false)] {
        spool.put_facts(CHANGES, &changes, PRIVATE)?;
        let status = host.status();
        assert_eq!((status.rollback_version.as_str(), status.rollback_needs_restore), ("0.9.0", needs), "{changes:?}");
        assert_eq!(status.history.len(), 1);
        if needs {
            assert!(host.control.roll_back("0.9.0", note()).is_err_and(|e| e.message.contains("--restore-database")));
        }
    }
    assert!(is_refused(host.control.roll_back("0.8.0", note()), *NOT_READY) && !spool.has(REQUEST));
    host.control.roll_back("0.9.0", note())?;
    let request: Request = spool.facts(REQUEST)?;
    assert_eq!((request.version.as_str(), request.rollback, request.requested_by.as_str()), ("0.9.0", true, "ann"));
    assert_eq!(host.phase(), (UpgradePhase::Requested, UpgradeReason::Requested));
    assert!(is_refused(host.control.roll_back("0.9.0", note()), *BUSY));
    // Nothing is fetched for it.
    host.tend();
    assert_eq!(host.phase().0, UpgradePhase::Requested);
    Ok(())
}

#[test]
fn what_nobody_has_to_ask_for_is_done_in_its_time() -> Result<()> {
    let wanted = |is_on: bool, scope: &str| {
        format!(
            r#","autoInstall":{is_on},"autoInstallScope":"UPDATE_SCOPE_{scope}","autoInstallWindowStart":"02:00","autoInstallWindowEnd":"04:00""#
        )
    };
    let offered = |is_on, scope| Host::offered(&wanted(is_on, scope));
    let is_begun = |host: &Host, minute| {
        host.control.install_if_it_is_time(minute);
        host.status().current.is_some_and(|one| one.automatic)
    };
    let host = offered(true, "MINOR")?;
    assert!(host.status().auto_install);
    assert!(!is_begun(&host, 119) && !is_begun(&host, 240) && is_begun(&host, 120));
    // What could not be had is not asked for again at once.
    host.control.renewal.installs.with(|hand| hand.refuse(Reason::Download));
    host.control.install_if_it_is_time(125);
    assert_eq!(host.phase().0, UpgradePhase::Refused);
    host.control.renewal.installs.with(|hand| hand.missed = Instant::now().checked_sub(LOOKED.1));
    host.control.install_if_it_is_time(125);
    assert_eq!(host.phase().0, UpgradePhase::Downloading);
    // What went wrong once is not done again every night.
    let host = offered(true, "MINOR")?;
    host.says(HISTORY, &vec![Upgrade::begun(Phase::RolledBack, NEW, OLD, 1)])?;
    assert!(!is_begun(&host, 120));
    // Nor is more than was allowed.
    assert!(!is_begun(&offered(true, "PATCH")?, 120) && !is_begun(&offered(false, "MINOR")?, 120));
    Ok(())
}

#[test]
fn who_asked_is_written_down() -> Result<()> {
    let host = Host::offered("")?;
    host.control.install_release(NEW, note())?;
    let found = host.control.entries(0, 100, "")?.0;
    let details: Vec<String> = found.into_iter().map(|one| gateon_proto::v1::AuditLog::from(one).details).collect();
    assert_eq!(details, [format!("upgrade to {NEW} requested")]);
    Ok(())
}
