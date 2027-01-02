// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Running programs of the host. While one runs no thread waits for it.

use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use beerus::{Code, Error, Result};
use kinetio::time::sleep;

/// How often it is looked whether it has ended.
const LOOK: Duration = Duration::from_millis(200);
/// The most of what it says that is kept, and the most of it on the disk.
const MOST: (u64, u64) = (16 * 1024, 8 * 1024 * 1024);

/// What programs are told of the gateway's variables.
const PASSED: [&str; 9] =
    ["HOME", "DOCKER_HOST", "DOCKER_CONFIG", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"];

/// The program of this name, in one of the directories of `path`.
pub fn find(path: &OsStr, name: &str) -> Option<PathBuf> {
    let is_program = |file: &PathBuf| file.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
    std::env::split_paths(path).filter(|dir| dir.is_absolute()).map(|dir| dir.join(name)).find(is_program)
}

/// Whether this process is root.
pub fn is_root() -> bool {
    std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
}

/// How a program ended.
#[derive(Debug, PartialEq)]
pub struct Ended {
    /// Its status; none when it was stopped.
    pub status: Option<i32>,
    /// The end of what it said.
    pub said: String,
}

/// What is run.
#[derive(Debug)]
pub struct Run<'a> {
    /// Where programs are.
    pub path: &'a OsString,
    /// Its name.
    pub program: &'a str,
    /// What it is told.
    pub args: &'a [String],
    /// What it reads.
    pub input: Option<&'a str>,
    /// How long it may take.
    pub patience: Duration,
    /// A directory of the gateway's own, for what it says.
    pub dir: &'a Path,
    /// What its environment says besides.
    pub told: &'a [(&'static str, String)],
}

/// A program that is stopped when nobody waits for it any more.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// A file without a name, which is gone when it is closed.
fn nameless(dir: &Path) -> Result<File> {
    let path = dir.join(format!(".program.{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let file = OpenOptions::new().read(true).append(true).create_new(true).mode(0o600).open(&path)?;
    std::fs::remove_file(&path)?;
    Ok(file)
}

fn end_of(said: &mut File) -> Result<String> {
    let length = said.metadata()?.len();
    said.seek(SeekFrom::Start(length.saturating_sub(MOST.0)))?;
    let mut text = Vec::new();
    said.take(MOST.0).read_to_end(&mut text)?;
    Ok(String::from_utf8_lossy(&text).trim().to_owned())
}

impl Run<'_> {
    fn start(&self, said: &File) -> Result<Running> {
        let missing = || Error::new(Code::NOT_FOUND, format!("there is no {} on this host", self.program));
        let program = find(self.path, self.program).ok_or_else(missing)?;
        let mut command = Command::new(program);
        // The gateway's own variables have secrets in them.
        command.args(self.args).env_clear().env("PATH", self.path).env("LC_ALL", "C").current_dir("/");
        command.envs(PASSED.iter().filter_map(|name| Some((name, std::env::var_os(name)?))));
        command.envs(self.told.iter().map(|(name, value)| (name, value)));
        command.stdout(said.try_clone()?).stderr(said.try_clone()?);
        command.stdin(if self.input.is_some() { Stdio::piped() } else { Stdio::null() });
        let mut running = Running(command.spawn()?);
        if let (Some(input), Some(mut to)) = (self.input, running.0.stdin.take()) {
            // A password, which a pipe has room for.
            let _ = to.write_all(input.as_bytes());
        }
        Ok(running)
    }

    /// Runs it until it ends, or it is time to stop it.
    ///
    /// # Errors
    /// When it cannot be started, or takes too long.
    pub async fn wait(&self, is_over: &dyn Fn() -> bool) -> Result<Ended> {
        let mut said = nameless(self.dir)?;
        let begun = Instant::now();
        let mut running = self.start(&said)?;
        loop {
            if let Some(status) = running.0.try_wait()? {
                return Ok(Ended { status: status.code(), said: end_of(&mut said)? });
            }
            if is_over() {
                return Ok(Ended { status: None, said: String::new() });
            }
            if begun.elapsed() > self.patience {
                return Err(Error::new(Code::TIMEOUT, format!("{} took too long and was stopped", self.program)));
            }
            if said.metadata()?.len() > MOST.1 {
                said.set_len(0)?;
            }
            sleep(LOOK).await;
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::scratch;

    /// Puts a program in `dir`.
    pub fn script(dir: &Path, name: &str, text: &str) -> Result<()> {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{text}\n"))?;
        Ok(std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?)
    }

    fn run(dir: &Path, text: &str, patience: Duration, is_over: bool) -> Result<Ended> {
        script(dir, "it", text)?;
        let args = ["a b".to_owned()];
        let path = dir.as_os_str().to_owned();
        let run = Run { path: &path, program: "it", args: &args, input: Some("in\n"), patience, dir, told: &[] };
        kinetio::block_on(run.wait(&|| is_over))
    }

    #[test]
    fn how_it_ends_and_what_it_says_is_known() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let long = Duration::from_secs(20);
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        let ended = run(dir.path(), "read line; echo \"$1 $line $CARGO_MANIFEST_DIR\" >&2; exit 3", long, false)?;
        assert_eq!(ended, Ended { status: Some(3), said: "a b in".into() });
        let much = "i=0; while [ $i -lt 3000 ]; do echo 0123456789; i=$((i+1)); done; echo end";
        let said = run(dir.path(), much, long, false)?.said;
        assert!(said.len() <= 16 * 1024 && said.len() > 16_000 && said.ends_with("end"));
        let path = dir.path().as_os_str().to_owned();
        let missing = Run { path: &path, program: "that", args: &[], input: None, patience: long, dir: dir.path(), told: &[] };
        assert!(kinetio::block_on(missing.wait(&|| false)).is_err_and(|e| e.code == Code::NOT_FOUND));
        Ok(())
    }

    #[test]
    fn one_that_does_not_end_is_stopped() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let pid = dir.path().join("pid");
        let text = format!("echo $$ > {}; while :; do :; done", pid.display());
        let is_gone = || -> Result<bool> {
            let id = std::fs::read_to_string(&pid)?;
            Ok(!Path::new("/proc").join(id.trim()).exists())
        };
        let begun = Instant::now();
        assert!(run(dir.path(), &text, Duration::from_millis(500), false).is_err_and(|e| e.code == Code::TIMEOUT));
        assert!(is_gone()? && begun.elapsed() < Duration::from_secs(10));
        let text = "while :; do :; done";
        assert_eq!(run(dir.path(), text, Duration::from_secs(20), true)?, Ended { status: None, said: String::new() });
        Ok(())
    }
}
