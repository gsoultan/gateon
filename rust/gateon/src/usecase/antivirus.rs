// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! `ClamAV` on this host. One thing is done to it at a time, by a job of its
//! own: what an administrator asked for, or what the settings say is due.

use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use beerus::encoding::rfc3339;
use beerus::{Error, Result};
use gateon_proto::v1::{ClamavConfig, DeepScanStatus, clamav_config::InstallationMode};
use jiff::tz::TimeZone;
use jiff::{Timestamp, Zoned};

use super::control::Control;
use super::trail::Note;
use crate::data::program::{Ended, Run, find, is_root};
use crate::domain::antivirus::{CONTAINER, Host, SETTINGS, SIGNATURES, Step, Work, is_local, scan, small, steps};
use crate::domain::cron::{Cron, Minute};
use crate::domain::fail::{BUSY, NOT_READY};

/// How often it is looked whether it is there.
const LOOK: Duration = Duration::from_secs(60);
/// How long after it could not be installed by itself that is tried again.
const AGAIN: Duration = Duration::from_secs(6 * 60 * 60);
/// How long a step may take, and a scan.
const PATIENCE: (Duration, Duration) = (Duration::from_secs(30 * 60), Duration::from_secs(24 * 60 * 60));
/// How many minutes that were missed are made up for.
const MOST_MISSED: i64 = 60;
/// How many of the files with malware in them are told.
const MOST_TOLD: usize = 20;
/// Not files, or those of others.
const NO_FILES: [&str; 4] = ["proc", "sys", "dev", "run"];

/// Something to do.
#[derive(Clone, PartialEq)]
enum Task {
    /// Something to `ClamAV`, perhaps with a password for it.
    Do(Work, Option<String>),
    /// All files are looked through.
    Scan,
}

impl fmt::Debug for Task {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Do(work, _) => write!(f, "{work:?}"),
            Self::Scan => f.write_str("Scan"),
        }
    }
}

#[derive(Debug, Default)]
struct State {
    next: Option<Task>,
    is_busy: bool,
    is_there: bool,
    looked: Option<Instant>,
    tried: Option<Instant>,
    /// Up to which minute the schedules were looked at.
    minute: Option<i64>,
    scan: DeepScanStatus,
}

/// What is known of `ClamAV`, and what is to be done.
#[derive(Debug, Default)]
pub(super) struct Antivirus(Mutex<State>);

impl Antivirus {
    fn with<T>(&self, of: impl FnOnce(&mut State) -> T) -> T {
        of(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// Something worth a line in the gateway's log.
#[derive(Debug, PartialEq)]
pub struct Told {
    /// Whether somebody has to see to it.
    pub is_bad: bool,
    /// What it is.
    pub what: String,
}

fn good(what: impl Into<String>) -> Told {
    Told { is_bad: false, what: what.into() }
}

fn bad(what: impl Into<String>) -> Told {
    Told { is_bad: true, what: what.into() }
}

/// Why a program failed, for people.
fn why(step: &Step, ended: &Ended) -> String {
    let from = ended.said.len().saturating_sub(600);
    let said = ended.said.get(ended.said.ceil_char_boundary(from)..).unwrap_or_default();
    let all = said.to_lowercase();
    let hint = if all.contains("read-only file system") {
        "; the file system is read-only, so install ClamAV yourself or choose Docker"
    } else if all.contains("permission denied") || all.contains("are you root") || all.contains("incorrect password") {
        "; the gateway may not do this here"
    } else {
        ""
    };
    let status = ended.status.map_or_else(|| "was stopped".into(), |status| format!("ended with status {status}"));
    format!("{} {status}{hint}: {said}", step.program)
}

/// Whether the host is too busy to look through its files now.
fn is_overloaded(load: &str, cores: usize) -> bool {
    let load: Option<f64> = load.split(' ').next().and_then(|load| load.parse().ok());
    #[expect(clippy::cast_precision_loss, reason = "there are few")]
    load.is_some_and(|load| load > cores as f64 * 2.0)
}

fn cores() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZero::get)
}

/// The directories with files of this host in them.
fn places(root: &Path) -> Vec<String> {
    let found = fs::read_dir(root).into_iter().flatten().flatten();
    let found = found.filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()));
    let mut places: Vec<String> = found
        .filter(|e| !NO_FILES.iter().any(|no| e.file_name() == *no))
        .filter_map(|e| e.path().to_str().map(str::to_owned))
        .collect();
    places.sort();
    places
}

fn minute(of: i64, zone: &TimeZone) -> Option<Minute> {
    let at: Zoned = Timestamp::from_second(of * 60).ok()?.to_zoned(zone.clone());
    let number = |n: i8| u32::try_from(n).ok();
    Some(Minute {
        minute: number(at.minute())?,
        hour: number(at.hour())?,
        day: number(at.day())?,
        month: number(at.month())?,
        weekday: number(at.weekday().to_sunday_zero_offset())?,
    })
}

/// What the schedules say is due in the minutes after the last one.
fn due(config: &ClamavConfig, last: i64, now: i64, zone: &TimeZone) -> Option<Task> {
    let learn = (&config.database_update_schedule, Task::Do(Work::Learn, None));
    let upgrade = (&config.app_update_schedule, Task::Do(Work::Upgrade, None));
    let all = [upgrade, learn, (&config.full_scan_schedule, Task::Scan)];
    let minutes: Vec<Minute> = (last.max(now - MOST_MISSED) + 1..=now).filter_map(|m| minute(m, zone)).collect();
    all.into_iter().find_map(|(schedule, task)| {
        let cron = Cron::read(schedule)?;
        minutes.iter().any(|minute| cron.is_at(*minute)).then_some(task)
    })
}

impl Control {
    fn clamav(&self) -> ClamavConfig {
        self.config().waf.as_ref().and_then(|waf| waf.clamav.clone()).unwrap_or_default()
    }

    fn on_host<T>(&self, password: Option<&str>, of: impl FnOnce(&Host<'_>) -> T) -> T {
        of(&Host { has: &|name| find(&self.env().path, name).is_some(), is_root: is_root(), password })
    }

    /// Whether it is there, as of the last look.
    pub fn is_clamav_there(&self) -> bool {
        self.antivirus.with(|state| state.is_there)
    }

    /// How the last scan went, and whether there is one.
    pub fn scan_status(&self) -> DeepScanStatus {
        self.antivirus.with(|state| state.scan.clone())
    }

    /// Has `task` done next. A scan gives way; nothing else does.
    fn have_done(&self, task: Task) -> Result<()> {
        self.antivirus.with(|state| {
            if state.next.is_some() || (state.is_busy && !state.scan.is_running) {
                return Err(Error::new(*BUSY, "something else is being done to ClamAV; try again when it is done"));
            }
            state.next = Some(task);
            Ok(())
        })
    }

    /// Has it installed this way, now and by the settings.
    ///
    /// # Errors
    /// When this host lacks something for it, or the settings cannot be kept.
    pub fn install_clamav(&self, mode: InstallationMode, password: &str, note: Note) -> Result<()> {
        let password = Some(password).filter(|password| !password.is_empty());
        let config = ClamavConfig { installation_mode: mode, ..self.clamav() };
        self.on_host(password, |host| steps(Work::Install, &config, host)).map_err(|why| Error::new(*NOT_READY, why))?;
        if self.clamav().installation_mode != mode {
            let to = |c: &mut gateon_proto::v1::GlobalConfig| {
                c.waf.get_or_insert_default().clamav.get_or_insert_default().installation_mode = mode;
            };
            self.edit_settings(true, Note { action: "update", resource: "global", ..note.clone() }, to)?;
        }
        self.have_done(Task::Do(Work::Install, password.map(str::to_owned)))?;
        self.note(note);
        Ok(())
    }

    /// Has it taken off this host, and not installed again by itself.
    ///
    /// # Errors
    /// As [`Self::install_clamav`].
    pub fn remove_clamav(&self, password: &str, note: Note) -> Result<()> {
        let password = Some(password).filter(|password| !password.is_empty());
        let config = self.clamav();
        self.on_host(password, |host| steps(Work::Remove, &config, host)).map_err(|why| Error::new(*NOT_READY, why))?;
        if config.auto_install {
            let off = |c: &mut gateon_proto::v1::GlobalConfig| {
                c.waf.get_or_insert_default().clamav.get_or_insert_default().auto_install = false;
            };
            self.edit_settings(true, Note { action: "update", resource: "global", ..note.clone() }, off)?;
        }
        self.have_done(Task::Do(Work::Remove, password.map(str::to_owned)))?;
        self.note(note);
        Ok(())
    }

    /// Has all files of this host looked through, unless they are.
    ///
    /// # Errors
    /// When this host lacks something for it.
    pub fn scan_host(&self, note: Note) -> Result<DeepScanStatus> {
        if !self.scan_status().is_running {
            self.on_host(None, |host| scan(&self.clamav(), &[], host)).map_err(|why| Error::new(*NOT_READY, why))?;
            self.have_done(Task::Scan)?;
            self.antivirus.with(|state| state.scan.is_running = true);
            self.note(note);
        }
        Ok(self.scan_status())
    }

    /// Runs a step; whoever waits for a scan to give way is heard.
    async fn step(&self, step: &Step, patience: Duration) -> Result<Ended> {
        let env = self.env();
        let run = Run {
            path: &env.path,
            program: &step.program,
            args: &step.args,
            input: step.input.as_deref(),
            patience,
            dir: &env.data_dir,
            told: &[],
        };
        run.wait(&|| self.antivirus.with(|state| state.scan.is_running && state.next.is_some())).await
    }

    async fn is_installed(&self, config: &ClamavConfig) -> bool {
        match config.installation_mode {
            InstallationMode::Unspecified => false,
            InstallationMode::Local => self.on_host(None, is_local),
            InstallationMode::Docker => {
                let filter = format!("name=^/{CONTAINER}$");
                let args = ["ps", "--filter", &filter, "--format", "{{.Names}}"].map(str::to_owned).to_vec();
                let step = Step { program: "docker".into(), args, input: None, may_fail: false, is_enough: false };
                self.step(&step, Duration::from_secs(20)).await.is_ok_and(|e| e.status == Some(0) && e.said == CONTAINER)
            }
        }
    }

    async fn carry_out(&self, work: Work, config: &ClamavConfig, password: Option<&str>) -> Result<(), String> {
        let mut all = self.on_host(password, |host| steps(work, config, host))?;
        let is_new = work == Work::Install && config.installation_mode == InstallationMode::Local && !all.is_empty();
        for step in &all {
            let ended = self.step(step, PATIENCE.0).await.map_err(|e| e.message)?;
            match ended.status {
                Some(0) if step.is_enough => return Ok(()),
                Some(0) => {}
                _ if step.may_fail => {}
                _ => return Err(why(step, &ended)),
            }
        }
        if is_new && !SIGNATURES.iter().any(|file| Path::new(file).exists()) {
            // Its own service may be fetching them already.
            all = self.on_host(password, |host| steps(Work::Learn, config, host)).unwrap_or_default();
            for step in &all {
                let _ = self.step(step, PATIENCE.0).await;
            }
        }
        if is_new && config.low_resource_mode && is_root() {
            keep_small(&SETTINGS).map_err(|e| format!("ClamAV is installed, and could not be kept small: {e}"))?;
            let restart = ["restart", "clamav-daemon"].map(str::to_owned).to_vec();
            let step = Step { program: "systemctl".into(), args: restart, input: None, may_fail: true, is_enough: false };
            let _ = self.step(&step, PATIENCE.0).await;
        }
        Ok(())
    }

    async fn scan_files(&self, config: &ClamavConfig) -> (&'static str, String, Vec<Told>) {
        if is_overloaded(&fs::read_to_string("/proc/loadavg").unwrap_or_default(), cores()) {
            return ("Skipped (High Load)", String::new(), vec![good("the host is busy, so its files are not scanned now")]);
        }
        let ways = match self.on_host(None, |host| scan(config, &places(Path::new("/")), host)) {
            Ok(ways) => ways,
            Err(why) => return ("Error occurred", why.clone(), vec![bad(why)]),
        };
        let mut failed = String::new();
        for step in &ways {
            match self.step(step, PATIENCE.1).await {
                Ok(Ended { status: Some(0), .. }) => {
                    return ("Clean", String::new(), vec![good("no malware was found on this host")]);
                }
                Ok(Ended { status: Some(1), said }) => {
                    let found = said.lines().filter(|line| line.ends_with(" FOUND")).take(MOST_TOLD);
                    return ("Threats found", String::new(), found.map(|line| bad(format!("malware: {line}"))).collect());
                }
                Ok(Ended { status: None, .. }) => {
                    return ("Stopped", String::new(), vec![good("the scan gave way to something else")]);
                }
                Ok(ended) => failed = why(step, &ended),
                Err(e) => failed = e.message,
            }
        }
        ("Error occurred", failed.clone(), vec![bad(format!("this host's files could not be scanned: {failed}"))])
    }

    /// What is to be done now, if anything.
    fn next_task(&self, config: &ClamavConfig, now: i64) -> Option<Task> {
        let zone = TimeZone::system();
        self.antivirus.with(|state| {
            let last = state.minute.replace(now).unwrap_or(now);
            let is_wanted = config.installation_mode != InstallationMode::Unspecified;
            let may_install = state.looked.is_some() && !state.is_there && state.tried.is_none_or(|at| at.elapsed() >= AGAIN);
            let scheduled = || due(config, last, now, &zone).filter(|_| is_wanted && state.is_there);
            let task = state
                .next
                .take()
                .or_else(scheduled)
                .or_else(|| (config.auto_install && is_wanted && may_install).then_some(Task::Do(Work::Install, None)))?;
            if task == Task::Scan {
                state.scan.is_running = true;
            } else {
                state.tried = Some(Instant::now());
            }
            state.is_busy = true;
            Some(task)
        })
    }

    /// Does what is to be done, and answers with what the log should have.
    pub async fn tend_clamav(self: &Arc<Self>) -> Vec<Told> {
        let config = self.clamav();
        let now = Timestamp::now().as_second();
        let mut told = Vec::new();
        let task = self.next_task(&config, now / 60);
        match &task {
            Some(Task::Scan) => {
                let (result, error, found) = self.scan_files(&config).await;
                let last_scan = rfc3339(std::time::SystemTime::now());
                let status = DeepScanStatus { is_running: false, last_scan, last_error: error, last_result: result.into() };
                self.antivirus.with(|state| state.scan = status);
                told = found;
            }
            Some(Task::Do(work, password)) => {
                let (name, done) = match work {
                    Work::Install => ("installed", "ClamAV is installed"),
                    Work::Remove => ("removed", "ClamAV is removed"),
                    Work::Upgrade => ("upgraded", "ClamAV is upgraded"),
                    Work::Learn => ("told of newer malware", "ClamAV knows of newer malware"),
                };
                told.push(match self.carry_out(*work, &config, password.as_deref()).await {
                    Ok(()) => good(done),
                    Err(why) => bad(format!("ClamAV could not be {name}: {why}")),
                });
            }
            None => {}
        }
        let is_time = self.antivirus.with(|state| state.looked.is_none_or(|at| at.elapsed() >= LOOK));
        if task.is_some() || is_time {
            let is_there = self.is_installed(&self.clamav()).await;
            self.antivirus.with(|state| (state.is_there, state.looked, state.is_busy) = (is_there, Some(Instant::now()), false));
        }
        told
    }
}

/// Keeps `ClamAV` small by the first of these files that is there.
fn keep_small(files: &[&str]) -> Result<()> {
    let Some(path) = files.iter().map(Path::new).find(|path| path.exists()) else { return Ok(()) };
    // Written in place: it stays whose it was, and who may read it still can.
    Ok(fs::write(path, small(&fs::read_to_string(path)?))?)
}

#[cfg(test)]
#[path = "antivirus_tests.rs"]
mod tests;
