// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Entries that are kept in files once their time in the database is over.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use beerus::{Code, Error, Result};
use kinetio_http::compress::{Deflater, gunzip, gzip};

use crate::domain::secret;

/// The most one file may unpack to. Its entries are bounded in number and in
/// length, and come to less.
const MOST: usize = 64 * 1024 * 1024;

/// The archives of one kind, in a directory of their own.
#[derive(Clone, Debug)]
pub struct Archive {
    dir: PathBuf,
    /// What the names of its files end with.
    suffix: &'static str,
}

/// A file of an archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filed {
    /// Its name.
    pub name: String,
    /// How many bytes it takes.
    pub size: u64,
    /// When it was written, in microseconds since 1970.
    pub at: i64,
}

fn no_such_file() -> Error {
    Error::new(Code::NOT_FOUND, "no such archive")
}

impl Archive {
    /// The archives in `dir`, which need not be there yet.
    pub fn new(dir: PathBuf) -> Self {
        Self { dir, suffix: ".json.gz" }
    }

    /// The same where each file has lines of JSON.
    pub fn of_lines(dir: PathBuf) -> Self {
        Self { dir, suffix: ".ndjson.gz" }
    }

    /// Writes `json` to a new file whose name begins with `name`, and returns
    /// its whole name once it is on the disk.
    ///
    /// # Errors
    /// When it is not, and then there is no file either.
    pub fn write(&self, name: &str, json: &[u8]) -> Result<String> {
        fs::create_dir_all(&self.dir)?;
        let random = data_encoding::HEXLOWER.encode(&secret::random::<4>()?);
        let name = format!("{name}_{random}{}", self.suffix);
        let path = self.dir.join(&name);
        // Only a whole file gets a name that is listed.
        let partial = path.with_extension("partial");
        let mut packed = Vec::new();
        gzip(&mut Deflater::new(), json, &mut packed);
        let done = create(&partial)
            .and_then(|mut file| file.write_all(&packed).and_then(|()| file.sync_all()))
            .and_then(|()| fs::rename(&partial, &path))
            .and_then(|()| File::open(&self.dir)?.sync_all());
        done.inspect_err(|_| {
            let _ = fs::remove_file(&partial);
            let _ = fs::remove_file(&path);
        })?;
        Ok(name)
    }

    /// Takes a file away. One that is gone already is no error.
    ///
    /// # Errors
    /// When it is still there.
    pub fn remove(&self, name: &str) -> Result<()> {
        match fs::remove_file(self.path(name)?) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// The files, newest first.
    ///
    /// # Errors
    /// When the directory cannot be read.
    pub fn list(&self) -> Result<Vec<Filed>> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut found = Vec::new();
        for entry in entries {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else { continue };
            // One may be removed meanwhile.
            let Ok(about) = entry.metadata() else { continue };
            if !name.ends_with(self.suffix) || !about.is_file() {
                continue;
            }
            let at = about.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).unwrap_or_default();
            found.push(Filed { name, size: about.len(), at: i64::try_from(at.as_micros()).unwrap_or(0) });
        }
        found.sort_by(|a, b| (b.at, &b.name).cmp(&(a.at, &a.name)));
        Ok(found)
    }

    fn path(&self, name: &str) -> Result<PathBuf> {
        let is_name = name.ends_with(self.suffix)
            && !name.starts_with('.')
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if is_name { Ok(self.dir.join(name)) } else { Err(no_such_file()) }
    }

    /// What was written to the file of this name.
    ///
    /// # Errors
    /// [`Code::NOT_FOUND`], or when it is damaged.
    pub fn read(&self, name: &str) -> Result<Vec<u8>> {
        let file = File::open(self.path(name)?).map_err(|e| match e.kind() {
            ErrorKind::NotFound => no_such_file(),
            _ => e.into(),
        })?;
        let mut packed = Vec::new();
        file.take(MOST as u64).read_to_end(&mut packed)?;
        let mut json = Vec::new();
        gunzip(&packed, &mut json, MOST).map_err(|e| Error::internal_msg(format!("the archive {name} is damaged: {e:?}")))?;
        Ok(json)
    }
}

/// A file only the gateway's own account reads.
fn create(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch;

    #[test]
    fn an_archive_reads_back_and_nothing_else_does() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let archive = Archive::new(dir.path().join("archives"));
        assert!(archive.list()?.is_empty());
        archive.write("audit_archive_2026-01-01_to_2026-01-02", b"[1,2]")?;
        let listed = archive.list()?;
        let [file] = listed.as_slice() else { return Err(Error::internal_msg(format!("{listed:?}"))) };
        assert_eq!(archive.read(&file.name)?, b"[1,2]");
        fs::write(dir.path().join("secret.json.gz"), "x")?;
        fs::write(dir.path().join("archives").join("notes.txt"), "x")?;
        for name in ["../secret.json.gz", "/etc/passwd", "", "absent.json.gz", "notes.txt", ".json.gz", "a\0.json.gz"] {
            assert!(archive.read(name).is_err_and(|e| e.code == Code::NOT_FOUND), "{name:?}");
        }
        assert_eq!(archive.list()?.len(), 1);
        assert!(archive.remove("../secret.json.gz").is_err() && dir.path().join("secret.json.gz").exists());
        archive.remove(&file.name)?;
        archive.remove(&file.name)?;
        assert!(archive.list()?.is_empty());
        Ok(())
    }
}
