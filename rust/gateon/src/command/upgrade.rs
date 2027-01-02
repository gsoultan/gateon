// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! `gateon upgrade`, which root asks for at a terminal, and `gateon
//! upgrade-helper`, which systemd starts when the gateway asks. The first
//! needs no gateway: it is how one that does not start gets a release that
//! does.

use std::io::{BufRead, Write, stdin, stdout};
use std::path::{Path, PathBuf};
use std::time::Duration;

use beerus::{Code, Error, Logger, Result};

use super::Words;
use super::reset::take_environment;
use crate::config::UpdatesEnv;
use crate::domain::fail::invalid;
use crate::domain::release::Version;
use crate::domain::upgrade::{Phase, Reason, Request, Upgrade};
use crate::usecase::{MACHINE, Release, Site, Systemd, Wish, newest, release_source};

/// The gateway's own directory, as the units have it.
const DATA: &str = "/var/lib/gateon";
/// How often it is looked whether the new gateway is there.
const PAUSE: Duration = Duration::from_millis(500);
/// What is there when systemd runs the host.
const SYSTEMD: &str = "/run/systemd/system";

fn refused(why: impl Into<String>) -> Error {
    Error::new(Code::CONFLICT, why)
}

/// Refuses whoever is not root, and a host without systemd.
pub(super) fn is_possible(command: &str) -> Result<()> {
    if !nix::unistd::geteuid().is_root() {
        return Err(refused(format!("run it as root: sudo gateon {command}")));
    }
    if !Path::new(SYSTEMD).is_dir() {
        return Err(refused("systemd does not run this host, and it is what would run the gateway"));
    }
    Ok(())
}

/// The installed program, which is this one.
pub(super) fn program() -> Result<PathBuf> {
    Ok(std::env::current_exe()?.canonicalize()?)
}

/// The systemd of this host, which says what it has to say in `dir`.
pub(super) fn systemd(dir: &Path) -> Systemd {
    let usual = || "/usr/sbin:/usr/bin:/sbin:/bin".into();
    Systemd { path: std::env::var_os("PATH").unwrap_or_else(usual), dir: dir.into() }
}

fn site(env: UpdatesEnv, data: PathBuf) -> Result<Site<Systemd>> {
    Ok(Site {
        running: env.running,
        program: program()?,
        data,
        release: None,
        keeper: systemd(&env.state),
        state: env.state,
        keys: env.keys,
        machine: MACHINE,
        patience: (env.patience, PAUSE),
        may_go_back: false,
        log: Logger::default(),
    })
}

/// Does what the gateway asked for.
pub fn help(words: &[String]) -> Result<()> {
    let read = Words::read(words, &[], &["--data-dir"])?;
    if let Some(word) = read.only()? {
        return Err(invalid(format!("{word:?} is one word too many")));
    }
    let site = site(UpdatesEnv::read()?, read.option("--data-dir").unwrap_or(DATA).into())?;
    // A request can be gone by the time this is started for it.
    kinetio::block_on(site.serve())?.map_or(Ok(()), |ended| told(&ended))
}

/// What is asked for at the terminal.
struct Asked<'a> {
    version: Option<Version>,
    source: Option<&'a str>,
    data: PathBuf,
    may_go_back: bool,
    is_sure: bool,
    rollback: bool,
    restore: bool,
}

impl<'a> Asked<'a> {
    fn read(words: &'a [String]) -> Result<Self> {
        let flags = ["--allow-downgrade", "--yes", "--rollback", "--restore-database"];
        let read = Words::read(words, &flags, &["--version", "--source", "--data-dir"])?;
        if let Some(word) = read.only()? {
            return Err(invalid(format!("{word:?} is one word too many; --version names a release")));
        }
        let has = |name: &str| read.option(name).is_some();
        let like = |text: &str| Version::read(text).ok_or_else(|| invalid(format!("{text:?} is no release such as 1.8.3")));
        if has("--restore-database") && !has("--rollback") {
            return Err(invalid("--restore-database goes with --rollback"));
        }
        if has("--rollback") && (has("--version") || has("--allow-downgrade") || has("--source")) {
            let why = "--rollback puts back the release that the last upgrade replaced; for another one there is --version \
                       with --allow-downgrade";
            return Err(invalid(why));
        }
        let data = read.option("--data-dir").map(PathBuf::from);
        Ok(Self {
            version: read.option("--version").map(like).transpose()?,
            source: read.option("--source"),
            data: data.or_else(|| std::env::var_os("GATEON_DATA_DIR").map(PathBuf::from)).unwrap_or_else(|| DATA.into()),
            may_go_back: has("--allow-downgrade"),
            is_sure: has("--yes"),
            rollback: has("--rollback"),
            restore: has("--restore-database"),
        })
    }

    /// Asks whether it is to be done.
    fn is_wanted(&self, question: &str) -> Result<bool> {
        if self.is_sure {
            return Ok(true);
        }
        print!("{question} [y/N] ");
        stdout().flush()?;
        let is_wanted = is_yes(&mut stdin().lock())?;
        if !is_wanted {
            println!("Nothing was changed.");
        }
        Ok(is_wanted)
    }
}

fn is_yes(from: &mut impl BufRead) -> Result<bool> {
    let mut answer = String::new();
    from.read_line(&mut answer)?;
    Ok(matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}

/// Installs a release, or puts the one before back.
pub fn run(words: &[String]) -> Result<()> {
    Asked::read(words)?;
    is_possible("upgrade")?;
    take_environment(None)?;
    let asked = Asked::read(words)?;
    let env = UpdatesEnv::read()?;
    kinetio::block_on(async { if asked.rollback { roll_back(&asked, env).await } else { install(&asked, env).await } })
}

async fn roll_back(asked: &Asked<'_>, env: UpdatesEnv) -> Result<()> {
    let site = site(env, asked.data.clone())?;
    let none = "there is no release to go back to: only the one that the last upgrade replaced is kept; for another one \
                there is --version with --allow-downgrade";
    let to = site.kept().ok_or_else(|| refused(none))?;
    let mut question = format!("Replace gateon {} with {to}, which was installed before it, and start it?", site.running);
    if asked.restore {
        question.push_str(
            "\nThe database will be as it was before the upgrade. What was written since is kept next to it, in a \
             database whose name ends in .failed-upgrade.",
        );
    }
    if !asked.is_wanted(&question)? {
        return Ok(());
    }
    println!("Putting gateon {to} back...");
    told(&site.go_back(Wish { to, by: "root (gateon upgrade --rollback)".into(), restore: asked.restore }).await?)
}

async fn install(asked: &Asked<'_>, env: UpdatesEnv) -> Result<()> {
    if env.keys.is_empty() {
        return Err(refused("this build believes nobody who signs releases; install one with the host's packages"));
    }
    let source = release_source(asked.source.or(env.source.as_deref()).unwrap_or_default()).to_owned();
    let version = match asked.version {
        Some(version) => version,
        None => newest(&source, &env.keys).await.map_err(|why| refused(format!("{source}: {why:?}")))?.0,
    };
    let is_newer = Version::read(&env.running).is_some_and(|running| version > running);
    if !is_newer && !asked.may_go_back {
        println!("gateon {} is installed, and {version} is not newer. Nothing was changed.", env.running);
        return Ok(());
    }
    if !asked.is_wanted(&format!("Replace gateon {} with {version}, and start it?", env.running))? {
        return Ok(());
    }
    // Where nobody but root can write.
    let dir = env.state.join("cli");
    println!("Fetching gateon {version}...");
    let wanted = Release { source: &source, version, keys: &env.keys, machine: MACHINE };
    let by = "root (gateon upgrade)".into();
    let request = Request { version: version.to_string(), requested_by: by, automatic: false, rollback: false };
    let left = match wanted.fetch().await {
        Ok(arrived) => arrived.leave(&dir, &request),
        Err(why) => Err(why),
    };
    let release = left.map_err(|why| refused(format!("gateon {version} {}. Nothing was changed", because(Some(why)))))?;
    println!("Installing it, and starting the gateway again...");
    let site = Site { release: Some(release), may_go_back: asked.may_go_back, ..site(env, asked.data.clone())? };
    site.serve().await?.map_or_else(|| Err(refused("somebody else took the release away")), |ended| told(&ended))
}

/// What was wrong with a release, to go on after its name.
fn because(why: Option<Reason>) -> &'static str {
    match why {
        Some(Reason::Signature | Reason::NoKey) => "is not signed by anybody this release believes",
        Some(Reason::Checksum) => "is not what its list says it is",
        Some(Reason::Malformed) => "has nothing in it for this host",
        Some(Reason::NotNewer) => "is not newer than what is installed",
        Some(Reason::Download) => "could not be fetched",
        Some(Reason::NoPrevious) => "has none before it to go back to",
        Some(Reason::NeedsRestore) => {
            "changed a database that the one before cannot use; --restore-database puts back the copy from before the upgrade, \
             if there is one"
        }
        _ => "could not be put in its place",
    }
}

/// How it ended, and whether that is what was wanted.
fn outcome(ended: &Upgrade) -> (bool, String) {
    let (target, before, why) = (&ended.target, &ended.previous, ended.reason);
    let is_wished = why.is_some_and(Reason::is_of_a_wish);
    let text = match (ended.phase, why) {
        (Phase::Succeeded, _) => format!("gateon {target} is installed and runs. {before} is kept, to go back to."),
        (Phase::RolledBack, Some(Reason::Requested)) => {
            let data = if ended.restore_database {
                " The database is as it was before the upgrade; what was written since is next to it, in one whose name ends in \
                 .failed-upgrade."
            } else {
                ""
            };
            format!("gateon {before} is back and runs, instead of {target}.{data}")
        }
        (Phase::RolledBack, _) => format!("gateon {target} did not start as it should, and {before} is back."),
        (Phase::Failed, Some(Reason::PreviousNotReady)) => {
            format!("gateon {before} did not start as it should, and {target} is installed again. journalctl -u gateon says why.")
        }
        (Phase::Failed, Some(Reason::Migrated)) => format!(
            "gateon {target} is installed and did not start as it should. It changed a database that {before} cannot use and of \
             which there is no copy, so it was left: see doc/self-upgrade.md."
        ),
        (Phase::Refused, _) => format!("gateon {target} {}. Nothing was changed.", because(why)),
        _ => format!("gateon {target} is installed and did not start as it should: see doc/self-upgrade.md."),
    };
    (ended.phase == Phase::Succeeded || (is_wished && ended.phase == Phase::RolledBack), text)
}

fn told(ended: &Upgrade) -> Result<()> {
    let (is_done, text) = outcome(ended);
    println!("{text}");
    if is_done { Ok(()) } else { Err(refused("it did not go as it should")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(said: &str) -> Vec<String> {
        said.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn what_cannot_be_meant_together_is_refused() -> Result<()> {
        for said in [
            "--restore-database",
            "--rollback --version 1.2.3",
            "--rollback --allow-downgrade",
            "--version new",
            "1.2.3",
            "--version",
            "--force",
        ] {
            let is_refused = Asked::read(&words(said)).is_err_and(|e| e.code == Code::INVALID);
            assert!(is_refused, "{said}");
        }
        let said = words("--version v1.2.3 --source https://x --data-dir /d --allow-downgrade --yes");
        let asked = Asked::read(&said)?;
        assert_eq!((asked.version, asked.source, asked.data.to_str()), (Version::read("1.2.3"), Some("https://x"), Some("/d")));
        assert!(asked.may_go_back && asked.is_sure && !asked.rollback && !asked.restore);
        let said = words("--rollback --restore-database");
        let asked = Asked::read(&said)?;
        assert!(asked.rollback && asked.restore && !asked.is_sure && !asked.may_go_back);
        Ok(())
    }

    #[test]
    fn only_a_yes_is_one() -> Result<()> {
        for (said, is) in [("y\n", true), ("YES \n", true), ("\n", false), ("", false), ("n\n", false), ("yeah\n", false)] {
            assert_eq!(is_yes(&mut said.as_bytes())?, is, "{said:?}");
        }
        Ok(())
    }

    #[test]
    fn how_it_ended_is_said() {
        for (phase, reason, is_done, says) in [
            (Phase::Succeeded, None, true, "gateon 2.0.0 is installed and runs"),
            (Phase::RolledBack, Some(Reason::NotReady), false, "1.0.0 is back"),
            (Phase::RolledBack, Some(Reason::Requested), true, "gateon 1.0.0 is back and runs"),
            (Phase::Failed, Some(Reason::PreviousNotReady), false, "2.0.0 is installed again"),
            (Phase::Failed, Some(Reason::Migrated), false, "no copy"),
            (Phase::Refused, Some(Reason::NeedsRestore), false, "--restore-database"),
            (Phase::Refused, Some(Reason::Checksum), false, "Nothing was changed"),
            (Phase::Failed, Some(Reason::Install), false, "self-upgrade"),
        ] {
            let ended = Upgrade { reason, ..Upgrade::begun(phase, "2.0.0", "1.0.0", 0) };
            let (done, text) = outcome(&ended);
            assert!(done == is_done && text.contains(says), "{phase:?} {reason:?}: {text}");
            assert!(!text.contains("failed-upgrade"));
        }
        let restored =
            Upgrade { reason: Some(Reason::Requested), restore_database: true, ..Upgrade::begun(Phase::RolledBack, "2", "1", 0) };
        assert!(outcome(&restored).1.contains(".failed-upgrade"));
    }
}
