// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a file is by what is in it, whatever it is called.

use memchr::memmem::find;

/// What can be said of a kind of file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// It can be run, by the system or by a server.
    Program,
    /// It is shown, and has no business with a program in it.
    Shown,
    /// It is a text that a browser runs.
    Page,
    /// It is a text.
    Text,
    /// It is something else.
    Other,
}

/// A kind of file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kind {
    /// What it is called, and what else it is.
    pub names: &'static [&'static str],
    /// What can be said of it.
    pub class: Class,
}

const fn kind(class: Class, names: &'static [&'static str]) -> Kind {
    Kind { names, class }
}

const WINDOWS: Kind = kind(
    Class::Program,
    &[
        "application/vnd.microsoft.portable-executable",
        "application/x-msdownload",
        "application/x-dosexec",
        "application/x-msdos-program",
        "application/x-exe",
        "application/exe",
    ],
);
const ELF: Kind = kind(Class::Program, &["application/x-executable", "application/x-elf", "application/x-sharedlib"]);
const MACH: Kind = kind(Class::Program, &["application/x-mach-binary", "application/x-mach-o"]);
const SHELL: Kind = kind(Class::Program, &["application/x-sh", "text/x-shellscript", "application/x-shellscript", "text/x-sh"]);
const PYTHON: Kind = kind(Class::Program, &["text/x-python", "application/x-python-code", "text/x-script.python"]);
const SCRIPT: Kind = kind(Class::Program, &["text/x-script", "application/x-script"]);
const PHP: Kind = kind(Class::Program, &["application/x-httpd-php", "text/x-php", "application/x-php", "application/php"]);
const HTML: Kind = kind(Class::Page, &["text/html", "application/xhtml+xml"]);
const SVG: Kind = kind(Class::Page, &["image/svg+xml"]);
const XML: Kind = kind(Class::Text, &["text/xml", "application/xml"]);
const PLAIN: Kind = kind(Class::Text, &["text/plain"]);
const ZIP: Kind = kind(Class::Other, &["application/zip", "application/x-zip-compressed"]);
const UNKNOWN: Kind = kind(Class::Other, &["application/octet-stream"]);

/// How files of a kind begin: what is where.
type Magic = (usize, &'static [u8], Kind);

const MAGIC: [Magic; 36] = [
    (0, b"\xff\xd8\xff", kind(Class::Shown, &["image/jpeg", "image/jpg", "image/pjpeg"])),
    (0, b"\x89PNG\r\n\x1a\n", kind(Class::Shown, &["image/png", "image/apng"])),
    (0, b"GIF87a", kind(Class::Shown, &["image/gif"])),
    (0, b"GIF89a", kind(Class::Shown, &["image/gif"])),
    (8, b"WEBP", kind(Class::Shown, &["image/webp"])),
    (8, b"WAVE", kind(Class::Shown, &["audio/wav", "audio/x-wav", "audio/wave"])),
    (8, b"AVI ", kind(Class::Shown, &["video/x-msvideo", "video/avi"])),
    (0, b"II*\0", kind(Class::Shown, &["image/tiff"])),
    (0, b"MM\0*", kind(Class::Shown, &["image/tiff"])),
    (0, b"\0\0\x01\0", kind(Class::Shown, &["image/vnd.microsoft.icon", "image/x-icon", "image/ico"])),
    (4, b"ftypheic", kind(Class::Shown, &["image/heic", "image/heif"])),
    (4, b"ftypmif1", kind(Class::Shown, &["image/heif", "image/heic", "image/avif"])),
    (4, b"ftypavif", kind(Class::Shown, &["image/avif"])),
    (4, b"ftypqt  ", kind(Class::Shown, &["video/quicktime"])),
    (4, b"ftypM4A ", kind(Class::Shown, &["audio/mp4", "audio/x-m4a", "audio/m4a"])),
    (4, b"ftyp", kind(Class::Shown, &["video/mp4", "audio/mp4", "video/3gpp"])),
    (0, b"\x1aE\xdf\xa3", kind(Class::Shown, &["video/webm", "video/x-matroska", "audio/webm"])),
    (0, b"ID3", kind(Class::Shown, &["audio/mpeg", "audio/mp3"])),
    (0, b"OggS", kind(Class::Shown, &["application/ogg", "audio/ogg", "video/ogg"])),
    (0, b"fLaC", kind(Class::Shown, &["audio/flac", "audio/x-flac"])),
    (0, b"%PDF-", kind(Class::Shown, &["application/pdf", "application/x-pdf"])),
    (0, b"wOFF", kind(Class::Other, &["font/woff", "application/font-woff"])),
    (0, b"wOF2", kind(Class::Other, &["font/woff2"])),
    (0, b"\x1f\x8b", kind(Class::Other, &["application/gzip", "application/x-gzip"])),
    (0, b"\xfd7zXZ\0", kind(Class::Other, &["application/x-xz"])),
    (0, b"7z\xbc\xaf\x27\x1c", kind(Class::Other, &["application/x-7z-compressed"])),
    (0, b"Rar!\x1a\x07", kind(Class::Other, &["application/vnd.rar", "application/x-rar-compressed", "application/x-rar"])),
    (0, b"\x28\xb5\x2f\xfd", kind(Class::Other, &["application/zstd"])),
    (257, b"ustar", kind(Class::Other, &["application/x-tar"])),
    (0, b"{\\rtf", kind(Class::Other, &["application/rtf", "text/rtf"])),
    (0, b"\0asm", kind(Class::Program, &["application/wasm"])),
    (0, b"SQLite format 3\0", kind(Class::Other, &["application/vnd.sqlite3", "application/x-sqlite3"])),
    (0, b"!<arch>\ndebian", kind(Class::Other, &["application/vnd.debian.binary-package", "application/x-deb"])),
    (0, b"\xed\xab\xee\xdb", kind(Class::Other, &["application/x-rpm"])),
    (
        0,
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        kind(
            Class::Other,
            &["application/x-ole-storage", "application/msword", "application/vnd.ms-excel", "application/vnd.ms-powerpoint"],
        ),
    ),
    (0, b"\xca\xfe\xba\xbe\0\0\0", kind(Class::Program, &["application/java-vm", "application/x-java-class"])),
];

/// A name that is in an archive, perhaps with another, and what that makes it.
type Inside = (&'static [u8], Option<&'static [u8]>, Kind);

/// Archives that are more than that, by a name that is in them; a document
/// with a macro goes before one without.
const IN_ARCHIVES: [Inside; 12] = [
    (b"word/", Some(b"vbaProject.bin"), kind(Class::Other, &["application/vnd.ms-word.document.macroenabled.12"])),
    (b"xl/", Some(b"vbaProject.bin"), kind(Class::Other, &["application/vnd.ms-excel.sheet.macroenabled.12"])),
    (b"ppt/", Some(b"vbaProject.bin"), kind(Class::Other, &["application/vnd.ms-powerpoint.presentation.macroenabled.12"])),
    (b"word/", None, kind(Class::Other, &["application/vnd.openxmlformats-officedocument.wordprocessingml.document"])),
    (b"xl/", None, kind(Class::Other, &["application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"])),
    (b"ppt/", None, kind(Class::Other, &["application/vnd.openxmlformats-officedocument.presentationml.presentation"])),
    (b"mimetypeapplication/vnd.oasis.opendocument.text", None, kind(Class::Other, &["application/vnd.oasis.opendocument.text"])),
    (
        b"mimetypeapplication/vnd.oasis.opendocument.spreadsheet",
        None,
        kind(Class::Other, &["application/vnd.oasis.opendocument.spreadsheet"]),
    ),
    (
        b"mimetypeapplication/vnd.oasis.opendocument.presentation",
        None,
        kind(Class::Other, &["application/vnd.oasis.opendocument.presentation"]),
    ),
    (b"mimetypeapplication/epub+zip", None, kind(Class::Other, &["application/epub+zip"])),
    (b"AndroidManifest.xml", None, kind(Class::Program, &["application/vnd.android.package-archive"])),
    (b"META-INF/", None, kind(Class::Program, &["application/java-archive", "application/x-java-archive"])),
];

/// What files are by the ends of their names, where what is in them does not
/// say it.
const ENDINGS: [(&str, &str); 34] = [
    ("txt", "text/plain"),
    ("log", "text/plain"),
    ("csv", "text/csv"),
    ("tsv", "text/tab-separated-values"),
    ("json", "application/json"),
    ("md", "text/markdown"),
    ("yaml", "application/yaml"),
    ("yml", "application/yaml"),
    ("ics", "text/calendar"),
    ("vcf", "text/vcard"),
    ("css", "text/css"),
    ("xml", "application/xml"),
    ("js", "text/javascript"),
    ("mjs", "text/javascript"),
    ("html", "text/html"),
    ("htm", "text/html"),
    ("xhtml", "text/html"),
    ("shtml", "text/html"),
    ("svg", "image/svg+xml"),
    ("php", "application/x-httpd-php"),
    ("phtml", "application/x-httpd-php"),
    ("phar", "application/x-httpd-php"),
    ("sh", "application/x-sh"),
    ("bash", "application/x-sh"),
    ("py", "text/x-python"),
    ("exe", "application/x-msdownload"),
    ("dll", "application/x-msdownload"),
    ("scr", "application/x-msdownload"),
    ("msi", "application/x-msdownload"),
    ("bat", "application/x-msdos-program"),
    ("cmd", "application/x-msdos-program"),
    ("jar", "application/java-archive"),
    ("class", "application/java-vm"),
    ("apk", "application/vnd.android.package-archive"),
];

/// Endings of what is shown.
const SHOWN: [&str; 24] = [
    "jpg", "jpeg", "png", "gif", "webp", "bmp", "tif", "tiff", "ico", "heic", "heif", "avif", "pdf", "mp3", "mp4", "m4a", "wav",
    "ogg", "flac", "webm", "mov", "avi", "mkv", "apng",
];

/// Texts that run nothing and that nothing runs, so that they are as good as
/// a plain one.
const PASSIVE: [&str; 9] = [
    "text/plain",
    "text/csv",
    "text/tab-separated-values",
    "application/json",
    "text/markdown",
    "application/yaml",
    "text/calendar",
    "text/vcard",
    "text/css",
];

/// The end of a file's name, in small letters. What Windows leaves out is
/// left out.
pub fn ending(name: &str) -> String {
    let name = name.split('\0').next().unwrap_or_default().trim_end_matches(['.', ' ']);
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    last.rsplit_once('.').map(|(_, end)| end.trim().to_ascii_lowercase()).unwrap_or_default()
}

/// The type a name ends in, if that says one.
pub fn named(name: &str) -> Option<&'static str> {
    let end = ending(name);
    ENDINGS.iter().find(|(of, _)| *of == end).map(|(_, kind)| *kind)
}

/// Whether a name says that the file is a picture or the like.
pub fn is_shown(name: &str) -> bool {
    SHOWN.contains(&ending(name).as_str())
}

/// Whether nothing runs a text of this type.
pub fn is_passive(kind: &str) -> bool {
    PASSIVE.contains(&kind)
}

/// Whether files of this type are texts.
pub fn is_textual(kind: &str) -> bool {
    kind.starts_with("text/")
        || ["json", "xml", "yaml", "javascript", "x-httpd-php", "x-sh"].iter().any(|end| kind.ends_with(end))
}

fn is_text(head: &[u8]) -> bool {
    let is_wide = head.starts_with(b"\xff\xfe") || head.starts_with(b"\xfe\xff");
    is_wide || !head.iter().any(|b| *b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0c | 0x1b) || *b == 0x7f)
}

fn starts(text: &[u8], with: &str) -> bool {
    text.get(..with.len()).is_some_and(|start| start.eq_ignore_ascii_case(with.as_bytes()))
}

/// What a text is.
fn text(head: &[u8]) -> Kind {
    let head = head.strip_prefix(b"\xef\xbb\xbf").unwrap_or(head).trim_ascii_start();
    if let Some(line) = head.strip_prefix(b"#!") {
        let line = line.split(|b| *b == b'\n').next().unwrap_or_default();
        let has = |what: &[u8]| find(line, what).is_some();
        return if has(b"python") {
            PYTHON
        } else if has(b"php") {
            PHP
        } else if has(b"sh") {
            SHELL
        } else {
            SCRIPT
        };
    }
    const PAGES: [&str; 9] =
        ["<!doctype html", "<html", "<head", "<body", "<script", "<iframe", "<title", "<style", "<meta http-equiv"];
    if starts(head, "<?php") || starts(head, "<?=") {
        PHP
    } else if PAGES.iter().any(|page| starts(head, page)) {
        HTML
    } else if starts(head, "<svg") || (starts(head, "<?xml") || starts(head, "<!")) && find(head, b"<svg").is_some() {
        SVG
    } else if starts(head, "<?xml") {
        if find(head, b"http://www.w3.org/1999/xhtml").is_some() { HTML } else { XML }
    } else {
        PLAIN
    }
}

fn number<const N: usize>(text: &[u8], at: usize) -> Option<[u8; N]> {
    text.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn is_elf(text: &[u8]) -> bool {
    let is_type = |of: [u8; 2]| matches!(of, [1..=4, 0] | [0, 1..=4]);
    text.starts_with(b"\x7fELF")
        && matches!(text.get(4..7), Some([1 | 2, 1 | 2, 1]))
        && number::<2>(text, 16).is_some_and(is_type)
}

fn is_mach(text: &[u8]) -> bool {
    // The fourth number is what it is for, and the fifth how many commands it
    // has.
    let read: fn([u8; 4]) -> u32 = match text.get(..4) {
        Some(b"\xfe\xed\xfa\xce" | b"\xfe\xed\xfa\xcf") => u32::from_be_bytes,
        Some(b"\xce\xfa\xed\xfe" | b"\xcf\xfa\xed\xfe") => u32::from_le_bytes,
        _ => return false,
    };
    let at = |at| number::<4>(text, at).map(read);
    at(12).is_some_and(|of| (1..=12).contains(&of)) && at(16).is_some_and(|many| (1..1000).contains(&many))
}

/// Whether the head of a program for Windows is here, which a small one that
/// does nothing comes before.
fn is_windows(text: &[u8]) -> bool {
    const MACHINES: [u16; 6] = [0x014c, 0x8664, 0x01c0, 0x01c4, 0xaa64, 0x0200];
    text.starts_with(b"PE\0\0")
        && number::<2>(text, 4).is_some_and(|machine| MACHINES.contains(&u16::from_le_bytes(machine)))
        && matches!(text.get(24..26), Some([0x0b, 1 | 2]))
}

/// What is in a file. Only its beginning is looked at, and for archives the
/// names in it.
pub fn of(content: &[u8]) -> Kind {
    let head = content.get(..content.len().min(8192)).unwrap_or_default();
    if is_text(head) && !head.is_empty() {
        let found = MAGIC.iter().find(|(at, magic, _)| *at == 0 && head.starts_with(magic));
        return found.map_or_else(|| text(head), |(.., kind)| *kind);
    }
    if is_elf(content) || content.starts_with(b"\x7fELF") {
        return ELF;
    }
    if head.starts_with(b"MZ") {
        return WINDOWS;
    }
    if is_mach(content) {
        return MACH;
    }
    if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
        let is_in = |name: &[u8]| find(content.get(..content.len().min(1 << 20)).unwrap_or_default(), name).is_some();
        let found =
            IN_ARCHIVES.iter().find(|(name, with, _)| is_in(name) && with.is_none_or(|with| find(content, with).is_some()));
        return found.map_or(ZIP, |(.., kind)| *kind);
    }
    // Two letters are not enough to tell a picture by.
    if head.starts_with(b"BM") && head.get(6..10) == Some(&[0; 4]) {
        return kind(Class::Shown, &["image/bmp", "image/x-ms-bmp"]);
    }
    if head.starts_with(b"BZh") {
        return kind(Class::Other, &["application/x-bzip2", "application/bzip2"]);
    }
    if matches!(head, [0xff, 0xf2 | 0xf3 | 0xfa | 0xfb, ..]) {
        return kind(Class::Shown, &["audio/mpeg", "audio/mp3"]);
    }
    let is_here = |(at, magic, _): &&Magic| head.get(*at..).is_some_and(|rest| rest.starts_with(magic));
    MAGIC.iter().find(is_here).map_or(UNKNOWN, |(.., kind)| *kind)
}

/// Whether a program is somewhere in a file. What is looked for is enough of
/// its head that a picture does not have it by chance: of four bytes alone,
/// one in a few hundred large pictures does.
pub fn has_program(content: &[u8]) -> bool {
    let any = |magic: &[u8], is_one: fn(&[u8]) -> bool| {
        memchr::memmem::find_iter(content, magic).any(|at| content.get(at..).is_some_and(is_one))
    };
    any(b"\x7fELF", is_elf)
        || any(b"PE\0\0", is_windows)
        || [b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"]
            .iter()
            .any(|magic| any(*magic, is_mach))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// The head of a program for Windows.
    pub fn windows() -> Vec<u8> {
        let mut all = b"MZ\x90\0".to_vec();
        all.resize(64, 0);
        all.extend_from_slice(b"PE\0\0\x64\x86\x02\0");
        all.resize(64 + 24, 0);
        all.extend_from_slice(&[0x0b, 2]);
        all
    }

    #[test]
    fn a_file_is_what_is_in_it() {
        let elf = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\0\x3e\0";
        for (content, name) in [
            (&b"\xff\xd8\xff\xe0\0\x10JFIF"[..], "image/jpeg"),
            (b"%PDF-1.7\n", "application/pdf"),
            (b"%PDF-1.7\n%\xe2\xe3\0", "application/pdf"),
            (b"RIFF\0\0\0\0WEBPVP8 ", "image/webp"),
            (b"\0\0\0\x20ftypisom", "video/mp4"),
            (b"\0\0\0\x20ftypheic", "image/heic"),
            (b"MZ\0\0", "application/x-msdownload"),
            (b"MZ is a ship's name", "text/plain"),
            (b"BMW sells cars", "text/plain"),
            (elf, "application/x-executable"),
            (b"#!/bin/bash\nls", "application/x-sh"),
            (b"#!/usr/bin/env python3\n", "text/x-python"),
            (b"\n <?php echo 1;", "application/x-httpd-php"),
            (b"\xef\xbb\xbf<!DOCTYPE HTML><p>", "text/html"),
            (b"<?xml version=\"1.0\"?><!-- a --><svg onload=\"x\"/>", "image/svg+xml"),
            (b"<?xml version=\"1.0\"?><a/>", "application/xml"),
            (b"a,b\n1,2\n", "text/plain"),
            ("h\u{e9}llo".as_bytes(), "text/plain"),
            (b"\x01\x02\x03", "application/octet-stream"),
            (b"", "application/octet-stream"),
            (b"PK\x03\x04\x14\0 a.txt", "application/zip"),
        ] {
            assert!(of(content).names.contains(&name), "{name}: {:?}", of(content));
        }
        let sheet = b"PK\x03\x04\x14\0 [Content_Types].xml PK\x03\x04 xl/workbook.xml";
        let is = |content: &[u8], end: &str| of(content).names.first().is_some_and(|name| name.ends_with(end));
        assert!(is(sheet, "spreadsheetml.sheet"));
        let macros = [&sheet[..], b" xl/vbaProject.bin"].concat();
        assert!(is(&macros, "macroenabled.12"));
    }

    #[test]
    fn a_program_is_found_in_a_picture_and_chance_is_none() {
        let picture = |inner: &[u8]| [b"\xff\xd8\xff\xe0", inner, b"\xff\xd9"].concat();
        assert!(has_program(&picture(&windows())));
        assert!(has_program(&picture(b"\x7fELF\x01\x01\x01\0\0\0\0\0\0\0\0\0\x03\0\x03\0")));
        assert!(has_program(&picture(b"\xcf\xfa\xed\xfe\x07\0\0\x01\x03\0\0\0\x02\0\0\0\x10\0\0\0")));
        for chance in
            [&b"PE\0\0\x12\x34"[..], b"\x7fELF\x77\x01\x02", b"\xcf\xfa\xed\xfe\x77\x12\x11\x01\x73\x11\x22\x33\x32", b"PE\0\0"]
        {
            assert!(!has_program(&picture(chance)), "{chance:?}");
        }
    }

    #[test]
    fn a_name_has_one_end() {
        for (name, end) in
            [("a.PHP", "php"), ("a.php. ", "php"), ("x/a.b\\c", ""), ("a.exe\0.jpg", "exe"), ("a.tar.gz", "gz"), ("a", "")]
        {
            assert_eq!(ending(name), end, "{name:?}");
        }
        assert_eq!((named("a.CSV"), named("a.what")), (Some("text/csv"), None));
    }
}
