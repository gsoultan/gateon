// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A directory that somebody else may write in.
//!
//! The gateway and the program that is root read what the other wrote. So a
//! name leads to nowhere but this directory, whatever somebody put there: no
//! link is followed, a pipe keeps nobody waiting, and nothing is read without
//! an end to it.

use std::fs::{File, Permissions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use kinetio_http::json::{self, FromJson, ToJson};
use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{AT_FDCWD, AtFlags, OFlag, openat, renameat};
use nix::sys::stat::{Mode, mkdirat};
use nix::unistd::{Gid, Uid, UnlinkatFlags, fchown, fchownat, unlinkat};

/// The longest file with a few facts in it.
const LONGEST: u64 = 64 * 1024;
/// How many directories may be in one another where all of them are given to
/// somebody.
const DEEPEST: u8 = 64;
/// A file for its owner alone.
pub const PRIVATE: u32 = 0o600;
/// A file that everybody reads and its owner writes.
pub const PUBLIC: u32 = 0o644;
/// A program.
pub const PROGRAM: u32 = 0o755;

/// The open directory.
#[derive(Debug)]
pub struct Folder(OwnedFd);

const OPENED: OFlag = OFlag::O_DIRECTORY.union(OFlag::O_CLOEXEC);

impl Folder {
    /// Opens it. Whoever chose the path may have a link in it.
    ///
    /// # Errors
    /// When it is not there, or not one.
    pub fn open(path: &Path) -> io::Result<Self> {
        Ok(Self(openat(AT_FDCWD, path, OPENED, Mode::empty())?))
    }

    /// The directory of this name in it.
    ///
    /// # Errors
    /// When it is not there, or only leads to one.
    pub fn within(&self, name: &str) -> io::Result<Self> {
        Ok(Self(openat(&self.0, name, OPENED | OFlag::O_NOFOLLOW, Mode::empty())?))
    }

    /// The same, which is made if need be and is for its owner alone.
    ///
    /// # Errors
    /// When it cannot be.
    pub fn make(&self, name: &str) -> io::Result<Self> {
        match mkdirat(&self.0, name, Mode::S_IRWXU) {
            Ok(()) | Err(Errno::EEXIST) => self.within(name),
            Err(e) => Err(e.into()),
        }
    }

    /// Opens a file to read it.
    ///
    /// # Errors
    /// When it is not there, or is none.
    pub fn file(&self, name: &str) -> io::Result<File> {
        let flags = OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
        let file = File::from(openat(&self.0, name, flags, Mode::empty())?);
        if file.metadata()?.is_file() {
            Ok(file)
        } else {
            Err(io::Error::new(ErrorKind::InvalidInput, format!("{name} is not a file")))
        }
    }

    /// What is in a file that is not longer than `most`.
    ///
    /// # Errors
    /// As [`Folder::file`], and when it is longer.
    pub fn read(&self, name: &str, most: u64) -> io::Result<Vec<u8>> {
        let mut all = Vec::new();
        self.file(name)?.take(most.saturating_add(1)).read_to_end(&mut all)?;
        if all.len() as u64 > most {
            return Err(io::Error::new(ErrorKind::FileTooLarge, format!("{name} is longer than {most} bytes")));
        }
        Ok(all)
    }

    /// The facts in a file.
    ///
    /// # Errors
    /// As [`Folder::read`], and when it says something else.
    pub fn facts<T: FromJson>(&self, name: &str) -> io::Result<T> {
        let text = self.read(name, LONGEST)?;
        json::from_slice(&text).map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("{name}: {e}")))
    }

    /// Writes a file with facts in it.
    ///
    /// # Errors
    /// As [`Folder::put`].
    pub fn put_facts(&self, name: &str, facts: &(impl ToJson + ?Sized), mode: u32) -> io::Result<()> {
        self.put(name, mode, |file| file.write_all(&json::to_vec(facts)))
    }

    /// Writes a file. Whoever reads the name finds what was there before, or
    /// all that `write` has written.
    ///
    /// # Errors
    /// When it cannot be, and then nothing has changed.
    pub fn put(&self, name: &str, mode: u32, write: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<()> {
        let partial = format!(".{name}.partial");
        self.remove(&partial)?;
        let flags = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let mut file = File::from(openat(&self.0, partial.as_str(), flags, Mode::S_IRUSR | Mode::S_IWUSR)?);
        let done = write(&mut file)
            .and_then(|()| file.set_permissions(Permissions::from_mode(mode)))
            .and_then(|()| file.sync_all())
            .and_then(|()| self.rename(&partial, name));
        done.inspect_err(|_| drop(self.remove(&partial)))
    }

    /// Gives a file another name, and whatever had that is gone.
    ///
    /// # Errors
    /// When it cannot be.
    pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        Ok(renameat(&self.0, from, &self.0, to)?)
    }

    /// Removes a file, if there is one.
    ///
    /// # Errors
    /// When it is still there.
    pub fn remove(&self, name: &str) -> io::Result<()> {
        match unlinkat(&self.0, name, UnlinkatFlags::NoRemoveDir) {
            Ok(()) | Err(Errno::ENOENT) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Gives it, and all that is in it, to this user and group. A link is
    /// given, and not what it leads to.
    ///
    /// # Errors
    /// When something in it is still somebody else's.
    pub fn give(&self, to: (u32, u32)) -> io::Result<()> {
        self.give_to((Uid::from_raw(to.0), Gid::from_raw(to.1)), DEEPEST)
    }

    fn give_to(&self, to: (Uid, Gid), deep: u8) -> io::Result<()> {
        let Some(deep) = deep.checked_sub(1) else {
            return Err(io::Error::new(ErrorKind::InvalidInput, "there are too many directories in one another"));
        };
        let mut names = Dir::openat(&self.0, ".", OPENED, Mode::empty())?;
        for entry in names.iter() {
            let entry = entry?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            fchownat(&self.0, name, Some(to.0), Some(to.1), AtFlags::AT_SYMLINK_NOFOLLOW)?;
            match openat(&self.0, name, OPENED | OFlag::O_NOFOLLOW, Mode::empty()) {
                Ok(dir) => Self(dir).give_to(to, deep)?,
                // A file, or a link.
                Err(Errno::ENOTDIR | Errno::ELOOP) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(fchown(&self.0, Some(to.0), Some(to.1))?)
    }

    /// Whether there is a file of this name with something in it.
    pub fn has(&self, name: &str) -> bool {
        self.file(name).and_then(|file| file.metadata()).is_ok_and(|about| about.len() > 0)
    }
}

/// Copies a file of one directory to another.
///
/// # Errors
/// When it cannot be, or is longer than `most`; then nothing has changed.
pub fn copy((from, name): (&Folder, &str), (to, other): (&Folder, &str), mode: u32, most: u64) -> io::Result<()> {
    let file = from.file(name)?;
    to.put(other, mode, |copy| {
        let copied = io::copy(&mut file.take(most.saturating_add(1)), copy)?;
        if copied > most { Err(io::Error::new(ErrorKind::FileTooLarge, format!("{name} is too long"))) } else { Ok(()) }
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use beerus::Result;
    use nix::unistd::mkfifo;

    use super::*;
    use crate::scratch;

    #[test]
    fn a_name_leads_to_nowhere_else() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let (secret, place) = (dir.path().join("secret"), dir.path().join("place"));
        fs::write(&secret, "root's")?;
        fs::create_dir(&place)?;
        fs::create_dir(dir.path().join("other"))?;
        let folder = Folder::open(&place)?;
        symlink(&secret, place.join("link"))?;
        symlink(dir.path().join("other"), place.join("away"))?;
        mkfifo(&place.join("pipe"), Mode::S_IRWXU).map_err(beerus::Error::internal)?;
        fs::create_dir(place.join("dir"))?;
        for name in ["link", "pipe", "dir", "absent"] {
            assert!(folder.read(name, 100).is_err() && !folder.has(name), "{name}");
        }
        assert!(folder.within("away").is_err() && folder.make("away").is_err());
        // What is written there takes the place of the link, and nothing of
        // what it led to. The name it is first written under may be one too.
        symlink(&secret, place.join(".link.partial"))?;
        folder.put("link", PUBLIC, |file| file.write_all(b"ours"))?;
        assert_eq!((fs::read_to_string(&secret)?, folder.read("link", 4)?), ("root's".into(), b"ours".to_vec()));
        assert_eq!(fs::metadata(place.join("link"))?.permissions().mode() & 0o777, PUBLIC);
        Ok(())
    }

    #[test]
    fn nothing_is_read_or_copied_without_an_end() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let folder = Folder::open(dir.path())?;
        folder.put("four", PRIVATE, |file| file.write_all(b"four"))?;
        assert!(folder.read("four", 4).is_ok() && folder.read("four", 3).is_err());
        copy((&folder, "four"), (&folder, "copy"), PROGRAM, 4)?;
        assert!(copy((&folder, "four"), (&folder, "copy"), PRIVATE, 3).is_err());
        assert_eq!((folder.read("copy", 9)?, folder.has(".copy.partial")), (b"four".to_vec(), false));
        folder.put("long", PRIVATE, |file| file.write_all(format!("\"{}\"", "a".repeat(70_000)).as_bytes()))?;
        assert!(folder.facts::<String>("long").is_err());
        Ok(())
    }

    #[test]
    fn what_was_there_stays_until_all_of_the_new_is() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let folder = Folder::open(dir.path())?.make("made")?;
        folder.put_facts("facts", &"old", PRIVATE)?;
        let broken = folder.put("facts", PRIVATE, |file| {
            file.write_all(b"\"ne")?;
            Err(ErrorKind::StorageFull.into())
        });
        assert!(broken.is_err());
        assert_eq!(folder.facts::<String>("facts")?, "old");
        let left = fs::read_dir(dir.path().join("made"))?.count();
        assert_eq!((left, fs::metadata(dir.path().join("made"))?.permissions().mode() & 0o777), (1, 0o700));
        folder.remove("facts")?;
        folder.remove("facts")?;
        assert!(!folder.has("facts"));
        Ok(())
    }
}
