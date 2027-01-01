// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Databases that say where an address is, in MaxMind's format.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Begins the description every such file ends with.
const MARK: &[u8] = b"\xab\xcd\xefMaxMind.com";
/// The most the format lets the description take.
const TAIL: u64 = 128 * 1024;

/// Whether the file at `path` is one.
pub fn is_database(path: &Path) -> bool {
    let read = || -> std::io::Result<Vec<u8>> {
        let mut file = File::open(path)?;
        let length = file.metadata()?.len();
        file.seek(SeekFrom::Start(length.saturating_sub(TAIL)))?;
        let mut tail = Vec::new();
        file.take(TAIL).read_to_end(&mut tail)?;
        Ok(tail)
    };
    !path.as_os_str().is_empty() && read().is_ok_and(|tail| tail.windows(MARK.len()).any(|w| w == MARK))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch;

    #[test]
    fn a_database_is_known_by_how_it_ends() -> beerus::Result<()> {
        let dir = scratch::Dir::new()?;
        let path = dir.path().join("x.mmdb");
        assert!(!is_database(&path) && !is_database(Path::new("")));
        std::fs::write(&path, "a page that says the download failed")?;
        assert!(!is_database(&path));
        std::fs::write(&path, [&vec![0; 200_000], MARK, b"\xe1"].concat())?;
        assert!(is_database(&path));
        Ok(())
    }
}
