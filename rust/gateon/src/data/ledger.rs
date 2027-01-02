// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A file that lines are added to, which never grows beyond its limit: the
//! one being written, and the one before it beside it.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use beerus::{Error, Result};
use nix::fcntl::OFlag;

/// A file of lines.
#[derive(Debug)]
pub struct Ledger {
    /// Where it is.
    pub path: PathBuf,
    /// The directory it may not leave, whatever link somebody lays there.
    within: Option<PathBuf>,
    /// How many bytes may wait to be written.
    most: usize,
    waiting: Mutex<Waiting>,
}

#[derive(Debug, Default)]
struct Waiting {
    lines: Vec<u8>,
    /// How many there was no room for.
    lost: u64,
}

impl Ledger {
    /// One at `path`. Nothing is opened yet.
    pub fn new(path: PathBuf, within: Option<PathBuf>, most: usize) -> Self {
        Self { path, within, most, waiting: Mutex::default() }
    }

    fn waiting<T>(&self, of: impl FnOnce(&mut Waiting) -> T) -> T {
        of(&mut self.waiting.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Adds a line, which has no end yet. It waits for [`Self::write`]: no
    /// request waits for a disk.
    pub fn add(&self, line: &[u8]) {
        self.waiting(|waiting| {
            if waiting.lines.len() + line.len() >= self.most {
                waiting.lost += 1;
                return;
            }
            waiting.lines.extend_from_slice(line);
            waiting.lines.push(b'\n');
        });
    }

    /// Whether it may not leave its directory.
    pub fn is_confined(&self) -> bool {
        self.within.is_some()
    }

    /// Whether nothing waits.
    pub fn is_empty(&self) -> bool {
        self.waiting(|waiting| waiting.lines.is_empty() && waiting.lost == 0)
    }

    /// Writes what waits; answers how many lines there was no room for. The
    /// file and the one before it stay within `limit` bytes together; 0 is
    /// for no limit. What cannot be written waits on.
    ///
    /// # Errors
    /// When it cannot be written.
    pub fn write(&self, limit: u64) -> Result<u64> {
        let (lines, lost) = self.waiting(|waiting| (std::mem::take(&mut waiting.lines), std::mem::take(&mut waiting.lost)));
        if let Err((left, e)) = self.append(&lines, limit / 2) {
            self.put_back(lines.get(left..).unwrap_or_default(), lost);
            return Err(Error::new(e.code, format!("{}: {}", self.path.display(), e.message)));
        }
        Ok(lost)
    }

    /// Has lines wait again, ahead of those that came since.
    fn put_back(&self, older: &[u8], lost: u64) {
        self.waiting(|waiting| {
            waiting.lines.splice(..0, older.iter().copied());
            waiting.lost += lost;
        });
    }

    /// Writes `lines`, at most `half` bytes of them to a file. What comes
    /// with an error is how much was written.
    fn append(&self, lines: &[u8], half: u64) -> Result<(), (usize, Error)> {
        let mut done = 0;
        if lines.is_empty() {
            return Ok(());
        }
        let (mut file, mut size) = self.open().map_err(|e| (done, e))?;
        if half > 0 && size > half {
            self.trim(&mut file, size - half).map_err(|e| (done, e))?;
            size = 0;
        }
        while let Some(rest) = lines.get(done..).filter(|rest| !rest.is_empty()) {
            let fits = fitting(rest, half.saturating_sub(size), half == 0);
            // A line longer than all there is room for is written whole.
            let length = if fits == 0 && size == 0 { first(rest) } else { fits };
            if length == 0 {
                drop(file);
                fs::rename(&self.path, self.before()).map_err(|e| (done, e.into()))?;
                (file, size) = self.open().map_err(|e| (done, e))?;
                continue;
            }
            file.write_all(rest.get(..length).unwrap_or_default()).map_err(|e| (done, e.into()))?;
            (done, size) = (done + length, size + length as u64);
        }
        Ok(())
    }

    fn before(&self) -> PathBuf {
        let mut name = self.path.clone().into_os_string();
        name.push(".1");
        name.into()
    }

    /// It is opened anew each time, so that one somebody has moved away or
    /// deleted is there again.
    fn open(&self) -> Result<(File, u64)> {
        let dir = self.path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let mut new = DirBuilder::new();
        new.recursive(true).mode(0o750);
        if let Some(within) = &self.within {
            new.create(within)?;
            let inside = dir.strip_prefix(within).map_err(|_| refused("it is not in the directory it belongs in"))?;
            let mut at = within.clone();
            for part in inside.components() {
                if !matches!(part, Component::Normal(_)) {
                    return Err(refused("it is not in the directory it belongs in"));
                }
                at.push(part);
                new.create(&at)?;
                if fs::symlink_metadata(&at)?.is_symlink() {
                    return Err(refused("a link leads out of the directory it belongs in"));
                }
            }
        } else {
            new.create(dir)?;
        }
        let mut options = options();
        options.append(true).create(true);
        if self.within.is_some() {
            options.custom_flags(OFlag::O_NOFOLLOW.bits());
        }
        let file = options.open(&self.path)?;
        let size = file.metadata()?.len();
        Ok((file, size))
    }

    /// Keeps of a file that is too large, for its limit was another, what
    /// comes after its first `gone` bytes, as the one before.
    fn trim(&self, file: &mut File, gone: u64) -> Result<()> {
        let before = self.before();
        match fs::remove_file(&before) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        let mut old = File::open(&self.path)?;
        old.seek(SeekFrom::Start(gone))?;
        let (mut byte, mut new) = ([0], options().create_new(true).open(before)?);
        let mut old = io::BufReader::new(old);
        // The first line is no whole one.
        while old.read(&mut byte)? == 1 && byte != *b"\n" {}
        io::copy(&mut old, &mut new)?;
        file.set_len(0)?;
        Ok(())
    }
}

/// Nobody but the gateway reads it: attacks are in it.
fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).mode(0o600);
    options
}

fn refused(why: &str) -> Error {
    crate::domain::fail::invalid(why)
}

/// The length of the first line, with its end.
fn first(lines: &[u8]) -> usize {
    lines.iter().position(|byte| *byte == b'\n').map_or(lines.len(), |at| at + 1)
}

/// How many bytes of `lines` are whole lines within `room`.
fn fitting(lines: &[u8], room: u64, is_endless: bool) -> usize {
    let room = usize::try_from(room).unwrap_or(usize::MAX);
    if is_endless || lines.len() <= room {
        return lines.len();
    }
    let within = lines.get(..room).unwrap_or_default();
    within.iter().rposition(|byte| *byte == b'\n').map_or(0, |at| at + 1)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use super::*;
    use crate::scratch;

    fn read(path: &Path) -> String {
        fs::read_to_string(path).unwrap_or_default()
    }

    #[test]
    fn it_and_the_one_before_stay_within_their_limit() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let path = dir.path().join("a/b.log");
        let ledger = Ledger::new(path.clone(), None, 1_000);
        for n in 10..30 {
            ledger.add(format!("line {n}").as_bytes());
        }
        // Four lines of eight bytes fit into one of them.
        assert_eq!((ledger.write(70)?, ledger.is_empty()), (0, true));
        assert_eq!(read(&path), "line 26\nline 27\nline 28\nline 29\n");
        assert_eq!(read(&ledger.before()), "line 22\nline 23\nline 24\nline 25\n");
        let mode = |path: &Path| fs::metadata(path).map(|m| m.permissions().mode() & 0o777);
        assert_eq!((mode(&path)?, mode(&ledger.before())?, mode(&dir.path().join("a"))?), (0o600, 0o600, 0o750));
        // One that is longer than all of it is not cut in two.
        ledger.add(&[b'x'; 50]);
        ledger.add(b"short");
        ledger.write(70)?;
        assert_eq!((read(&path).as_str(), read(&ledger.before()).len()), ("short\n", 51));
        ledger.add(&[b'y'; 500]);
        ledger.write(0)?;
        assert_eq!(read(&path).len(), 6 + 501);
        Ok(())
    }

    #[test]
    fn one_that_was_too_large_keeps_its_newest_lines() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let path = dir.path().join("b.log");
        fs::write(&path, (10..30).map(|n| format!("line {n}\n")).collect::<String>())?;
        let ledger = Ledger::new(path.clone(), None, 1_000);
        ledger.add(b"new");
        ledger.write(70)?;
        assert_eq!((read(&path).as_str(), read(&ledger.before()).as_str()), ("new\n", "line 26\nline 27\nline 28\nline 29\n"));
        Ok(())
    }

    #[test]
    fn what_cannot_be_written_waits_as_long_as_there_is_room() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let path = dir.path().join("b.log");
        fs::create_dir(&path)?;
        let ledger = Ledger::new(path.clone(), None, 12);
        ["one", "two", "three"].iter().for_each(|line| ledger.add(line.as_bytes()));
        let refused = ledger.write(0).err().map(|e| e.message).unwrap_or_default();
        assert!(refused.starts_with(&*path.to_string_lossy()), "{refused}");
        ledger.add(b"fo");
        fs::remove_dir(&path)?;
        assert_eq!((ledger.write(0)?, read(&path).as_str()), (1, "one\ntwo\nfo\n"));
        fs::remove_file(&path)?;
        ledger.add(b"again");
        ledger.put_back(b"before\n", 2);
        assert_eq!((ledger.write(0)?, read(&path).as_str()), (2, "before\nagain\n"));
        Ok(())
    }

    #[test]
    fn no_link_leads_out_of_the_directory_it_belongs_in() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let (within, outside) = (dir.path().join("audit"), dir.path().join("outside"));
        fs::create_dir(&within)?;
        fs::create_dir(&outside)?;
        fs::write(outside.join("crontab"), "")?;
        symlink(&outside, within.join("team"))?;
        symlink(outside.join("crontab"), within.join("a.log"))?;
        for name in ["team/a.log", "team/deep/a.log", "a.log", "../outside/crontab"] {
            let ledger = Ledger::new(within.join(name), Some(within.clone()), 1_000);
            ledger.add(b"* * * * * root evil");
            assert!(ledger.write(0).is_err(), "{name}");
        }
        assert_eq!((read(&outside.join("crontab")).as_str(), fs::read_dir(&outside)?.count()), ("", 1));
        let ledger = Ledger::new(within.join("other/a.log"), Some(within.clone()), 1_000);
        ledger.add(b"fine");
        ledger.write(0)?;
        assert_eq!(read(&within.join("other/a.log")), "fine\n");
        Ok(())
    }
}
