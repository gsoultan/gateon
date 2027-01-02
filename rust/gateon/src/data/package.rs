// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Archives that others publish, and the one file in each that is wanted.

use std::fs::File;
use std::io::{self, Error, ErrorKind, Read, Write};

use aws_lc_rs::digest::{Context, SHA256};
use flate2::read::GzDecoder;

/// One record of a tar archive.
const BLOCK: u64 = 512;
/// How many files an archive can have before the one that is wanted.
const MOST_FILES: usize = 64;

fn bad(why: &str) -> Error {
    Error::new(ErrorKind::InvalidData, why)
}

/// The size in a tar header, which is in octal digits.
fn size(header: &[u8]) -> Option<u64> {
    let digits = std::str::from_utf8(header.get(124..136)?).ok()?;
    u64::from_str_radix(digits.trim_matches(['\0', ' ']), 8).ok()
}

/// Writes the first file whose name `is_wanted` from a packed archive. The
/// archive's own names are never one of this host's.
///
/// # Errors
/// When there is none, or it is larger than `most`, or does not end there.
pub fn unpack(archive: impl Read, is_wanted: impl Fn(&[u8]) -> bool, most: u64, to: &mut impl Write) -> io::Result<()> {
    let mut archive = GzDecoder::new(archive);
    let mut header = [0; 512];
    for _ in 0..MOST_FILES {
        archive.read_exact(&mut header)?;
        let size = size(&header).ok_or_else(|| bad("a file has no size"))?;
        let name = header.split(|b| *b == 0).next().unwrap_or_default();
        if size > most {
            return Err(bad("a file is too large"));
        }
        let is_file = matches!(header.get(156), Some(0 | b'0'));
        if is_file && is_wanted(name) {
            let written = io::copy(&mut archive.by_ref().take(size), to)?;
            return if written == size && size > 0 { Ok(()) } else { Err(bad("it ends within the file")) };
        }
        io::copy(&mut archive.by_ref().take(size.next_multiple_of(BLOCK)), &mut io::sink())?;
    }
    Err(bad("it is not among its files"))
}

/// Copies what has this SHA-256. What is checked is what is copied, for
/// somebody else may write in the file it is read from.
///
/// # Errors
/// When it has another, or is longer than `most`.
pub fn copy_if_it_is(sum: &[u8], from: impl Read, most: u64, to: &mut impl Write) -> io::Result<()> {
    let mut from = from.take(most.saturating_add(1));
    let (mut counted, mut piece) = (Context::new(&SHA256), vec![0; 64 * 1024]);
    let mut length = 0;
    loop {
        let read = from.read(&mut piece)?;
        let Some(read) = piece.get(..read).filter(|read| !read.is_empty()) else { break };
        length += read.len() as u64;
        counted.update(read);
        to.write_all(read)?;
    }
    if length <= most && counted.finish().as_ref() == sum { Ok(()) } else { Err(bad("it is not the file that the list names")) }
}

/// The machine that this is, as releases name it.
pub const MACHINE: &str = if cfg!(target_arch = "x86_64") {
    "amd64"
} else if cfg!(target_arch = "aarch64") {
    "arm64"
} else {
    std::env::consts::ARCH
};

/// Whether a file is a program for this kind of machine.
///
/// # Errors
/// When it is not, and what it is instead.
pub fn is_program(mut file: &File, machine: &str) -> io::Result<()> {
    let mut head = [0; 20];
    file.read_exact(&mut head)?;
    // What a 64-bit program in ELF, the low byte first, begins with.
    let is_elf = head.starts_with(b"\x7fELF\x02\x01");
    let built_for = match head.last_chunk::<2>().map(|kind| u16::from_le_bytes(*kind)) {
        Some(62) => "amd64",
        Some(183) => "arm64",
        _ => "another machine",
    };
    match (is_elf, built_for == machine) {
        (true, true) => Ok(()),
        (true, false) => Err(bad(&format!("the program is built for {built_for}"))),
        (false, _) => Err(bad("the file is no program")),
    }
}

#[cfg(test)]
pub mod tests {
    use aws_lc_rs::digest::digest;
    use beerus::Result;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;
    use crate::scratch;

    /// A packed archive with files of these kinds, names and contents.
    pub fn packed(files: &[(u8, &str, &[u8])]) -> Result<Vec<u8>> {
        let mut archive = GzEncoder::new(Vec::new(), Compression::fast());
        for (kind, name, content) in files {
            let mut header = name.as_bytes().to_vec();
            header.resize(124, 0);
            write!(header, "{:011o}\0", content.len())?;
            header.resize(156, 0);
            header.push(*kind);
            header.resize(512, 0);
            archive.write_all(&header)?;
            archive.write_all(content)?;
            archive.write_all(&vec![0; content.len().next_multiple_of(512) - content.len()])?;
        }
        archive.write_all(&[0; 1024])?;
        Ok(archive.finish()?)
    }

    /// The first bytes of a program for this kind of machine, and `more`.
    pub fn program(machine: &str, more: &str) -> Vec<u8> {
        let mut head = b"\x7fELF\x02\x01".to_vec();
        head.resize(18, 0);
        head.extend(if machine == "arm64" { 183_u16 } else { 62 }.to_le_bytes());
        head.extend_from_slice(more.as_bytes());
        head
    }

    fn unpacked(archive: &[u8], most: u64) -> Option<Vec<u8>> {
        let mut to = Vec::new();
        unpack(archive, |name| name == b"a/gateon", most, &mut to).ok().map(|()| to)
    }

    #[test]
    fn only_the_file_of_just_this_name_is_taken() -> Result<()> {
        let (file, link) = (b'0', b'2');
        let long = vec![7; 1500];
        let good =
            packed(&[(b'5', "a/", b""), (file, "gateon", b"no"), (file, "a/gateon.sh", b"no"), (file, "a/gateon", &long)])?;
        assert_eq!(unpacked(&good, 1500), Some(long));
        assert_eq!(unpacked(&good, 1499), None);
        for bad in [
            packed(&[(file, "b/gateon", b"no")])?,
            packed(&[(link, "a/gateon", b"")])?,
            packed(&[(file, "a/gateon", b"")])?,
            good.get(..good.len() / 2).unwrap_or_default().to_vec(),
            b"no archive".to_vec(),
        ] {
            assert_eq!(unpacked(&bad, 1500), None);
        }
        // Packed whole, of an archive that was not.
        let mut short = Vec::new();
        GzDecoder::new(&good[..]).read_to_end(&mut short)?;
        let mut again = GzEncoder::new(Vec::new(), Compression::fast());
        again.write_all(short.get(..short.len() - 2048).unwrap_or_default())?;
        assert_eq!(unpacked(&again.finish()?, 1500), None);
        // One that goes on for ever is not walked through for ever.
        let many = vec![(file, "x", &b""[..]); MOST_FILES];
        assert_eq!(unpacked(&packed(&[&many[..], &[(file, "a/gateon", b"late")]].concat())?, 9), None);
        Ok(())
    }

    #[test]
    fn a_copy_is_of_what_the_list_names() {
        let content = vec![3; 200_000];
        let sum = digest(&SHA256, &content);
        let copied = |sum: &[u8], most| {
            let mut to = Vec::new();
            copy_if_it_is(sum, &content[..], most, &mut to).is_ok_and(|()| to == content)
        };
        assert!(copied(sum.as_ref(), 200_000) && !copied(sum.as_ref(), 199_999));
        assert!(!copied(&[0; 32], 200_000) && !copied(b"", 200_000));
    }

    #[test]
    fn a_program_is_one_for_this_machine() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let is = |content: &[u8], machine| -> Result<bool> {
            let path = dir.path().join("program");
            std::fs::write(&path, content)?;
            Ok(is_program(&File::open(path)?, machine).is_ok())
        };
        assert!(is(&program("amd64", ""), "amd64")? && is(&program("arm64", "x"), "arm64")?);
        assert!(
            !is(&program("arm64", ""), "amd64")? && !is(b"#!/bin/sh\necho 0123456789", "amd64")? && !is(b"\x7fELF", "amd64")?
        );
        // This test is one.
        assert!(is_program(&File::open(std::env::current_exe()?)?, MACHINE).is_ok());
        Ok(())
    }
}
