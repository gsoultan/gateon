// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Entries that are kept in files once their time in the database is over.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use beerus::{Code, Error, Result};
use gateon_proto::v1;
use kinetio_http::compress::{Deflater, gunzip, gzip};

use crate::domain::audit::written;
use crate::domain::secret;

const SUFFIX: &str = ".json.gz";
/// The most one file may unpack to. Its entries are bounded in number and in
/// length, and come to less.
const MOST: usize = 64 * 1024 * 1024;

/// The archives of one kind, in a directory of their own.
#[derive(Clone, Debug)]
pub struct Archive(PathBuf);

fn no_such_file() -> Error {
    Error::new(Code::NOT_FOUND, "no such archive")
}

impl Archive {
    /// The archives in `dir`, which need not be there yet.
    pub fn new(dir: PathBuf) -> Self {
        Self(dir)
    }

    /// Writes `json` to a new file whose name begins with `name`, and returns
    /// once it is on the disk.
    ///
    /// # Errors
    /// When it is not, and then there is no file either.
    pub fn write(&self, name: &str, json: &[u8]) -> Result<()> {
        fs::create_dir_all(&self.0)?;
        let random = data_encoding::HEXLOWER.encode(&secret::random::<4>()?);
        let path = self.0.join(format!("{name}_{random}{SUFFIX}"));
        // Only a whole file gets a name that is listed.
        let partial = path.with_extension("partial");
        let mut packed = Vec::new();
        gzip(&mut Deflater::new(), json, &mut packed);
        let done = create(&partial)
            .and_then(|mut file| file.write_all(&packed).and_then(|()| file.sync_all()))
            .and_then(|()| fs::rename(&partial, &path))
            .and_then(|()| File::open(&self.0)?.sync_all());
        done.inspect_err(|_| {
            let _ = fs::remove_file(&partial);
            let _ = fs::remove_file(&path);
        })?;
        Ok(())
    }

    /// The files, newest first.
    ///
    /// # Errors
    /// When the directory cannot be read.
    pub fn list(&self) -> Result<Vec<v1::AuditArchive>> {
        let entries = match fs::read_dir(&self.0) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut found = Vec::new();
        for entry in entries {
            let entry = entry?;
            let Ok(filename) = entry.file_name().into_string() else { continue };
            // One may be removed meanwhile.
            let Ok(about) = entry.metadata() else { continue };
            if !filename.ends_with(SUFFIX) || !about.is_file() {
                continue;
            }
            let at = about.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).unwrap_or_default();
            found.push(v1::AuditArchive {
                filename,
                size: i64::try_from(about.len()).unwrap_or(i64::MAX),
                created_at: written(i64::try_from(at.as_micros()).unwrap_or(0)),
            });
        }
        found.sort_by(|a, b| (&b.created_at, &b.filename).cmp(&(&a.created_at, &a.filename)));
        Ok(found)
    }

    /// What was written to the file of this name.
    ///
    /// # Errors
    /// [`Code::NOT_FOUND`], or when it is damaged.
    pub fn read(&self, name: &str) -> Result<Vec<u8>> {
        let is_name =
            name.ends_with(SUFFIX) && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if !is_name || name.starts_with('.') {
            return Err(no_such_file());
        }
        let file = File::open(self.0.join(name)).map_err(|e| match e.kind() {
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
        assert_eq!(archive.read(&file.filename)?, b"[1,2]");
        fs::write(dir.path().join("secret.json.gz"), "x")?;
        fs::write(dir.path().join("archives").join("notes.txt"), "x")?;
        for name in ["../secret.json.gz", "/etc/passwd", "", "absent.json.gz", "notes.txt", ".json.gz", "a\0.json.gz"] {
            assert!(archive.read(name).is_err_and(|e| e.code == Code::NOT_FOUND), "{name:?}");
        }
        assert_eq!(archive.list()?.len(), 1);
        Ok(())
    }
}
