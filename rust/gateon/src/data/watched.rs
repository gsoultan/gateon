// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is in the files that the operator wants watched.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use aws_lc_rs::digest::{Context, SHA256};
use nix::fcntl::OFlag;

/// The most files that are watched.
const MOST: usize = 100_000;
/// How many directories may be in one another.
const DEEPEST: usize = 64;
/// How much is read at once.
const PIECE: usize = 64 * 1024;

/// What a file has in it: its SHA-256. Nothing where it cannot be read.
pub type Content = Option<[u8; 32]>;

/// The files there are, and what each has in it.
#[derive(Debug, Default)]
pub struct Files {
    /// By their paths.
    pub all: BTreeMap<PathBuf, Content>,
    /// Whether there are more than are watched.
    pub is_cut: bool,
}

/// Reads every file at and under `paths`, for as long as `is_wanted`. A link
/// leads to somewhere that nobody said, so none is followed. Nothing when it
/// was no longer wanted.
pub fn look(paths: &[PathBuf], is_wanted: &dyn Fn() -> bool) -> Option<Files> {
    let mut found = Files::default();
    let mut waiting: Vec<(PathBuf, usize)> = paths.iter().map(|path| (path.clone(), 0)).collect();
    let mut piece = vec![0; PIECE];
    while let Some((path, depth)) = waiting.pop() {
        if !is_wanted() {
            return None;
        }
        if found.all.len() >= MOST || waiting.len() >= MOST {
            found.is_cut = true;
            return Some(found);
        }
        let kind = match fs::symlink_metadata(&path) {
            Ok(of) => of.file_type(),
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => {
                found.all.insert(path, None);
                continue;
            }
        };
        if kind.is_file() {
            match content(&path, &mut piece, is_wanted) {
                // It went after it was listed.
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                read => drop(found.all.insert(path, read.ok())),
            }
        } else if kind.is_dir() {
            match fs::read_dir(&path).and_then(Iterator::collect::<io::Result<Vec<_>>>) {
                Ok(_) if depth >= DEEPEST => found.is_cut = true,
                Ok(all) => waiting.extend(all.into_iter().map(|one| (one.path(), depth + 1))),
                Err(_) => drop(found.all.insert(path, None)),
            }
        }
    }
    Some(found)
}

fn open(path: &Path) -> io::Result<File> {
    // Somebody may have put a link or a pipe there just now.
    let flags = OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
    let file = OpenOptions::new().read(true).custom_flags(flags.bits()).open(path)?;
    if file.metadata()?.is_file() { Ok(file) } else { Err(ErrorKind::InvalidInput.into()) }
}

fn content(path: &Path, piece: &mut [u8], is_wanted: &dyn Fn() -> bool) -> io::Result<[u8; 32]> {
    let mut file = open(path)?;
    let mut sum = Context::new(&SHA256);
    while is_wanted() {
        let read = file.read(piece)?;
        if read == 0 {
            break;
        }
        sum.update(piece.get(..read).unwrap_or_default());
    }
    sum.finish().as_ref().try_into().map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use beerus::Result;

    use super::*;
    use crate::scratch;

    #[test]
    fn the_files_under_a_directory_are_read_and_no_link_is_followed() -> Result<()> {
        let (dir, other) = (scratch::Dir::new()?, scratch::Dir::new()?);
        let at = |name: &str| dir.path().join(name);
        fs::create_dir(at("in"))?;
        fs::write(at("a"), "one")?;
        fs::write(at("in/b"), vec![7; 3 * PIECE + 1])?;
        fs::write(other.path().join("secret"), "x")?;
        symlink(other.path(), at("in/away"))?;
        symlink(other.path().join("secret"), at("in/file"))?;
        assert!(open(&at("in/file")).is_err() && open(&at("a")).is_ok(), "one that was put there just now");
        let paths = [dir.path().to_owned(), at("a"), at("missing")];
        let found = look(&paths, &|| true).unwrap_or_default();
        assert_eq!(found.all.keys().collect::<Vec<_>>(), [&at("a"), &at("in/b")]);
        let of = |bytes: &[u8]| Some(aws_lc_rs::digest::digest(&SHA256, bytes).as_ref().to_vec());
        let sums: Vec<_> = found.all.values().map(|sum| sum.map(|sum| sum.to_vec())).collect();
        assert_eq!((sums, found.is_cut), (vec![of(b"one"), of(&vec![7; 3 * PIECE + 1])], false));
        assert!(look(&paths, &|| false).is_none(), "nobody waits for it at the end");
        Ok(())
    }
}
