// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Traces in files, one for each hour in which the requests began.
//!
//! A file is a row of pieces: one that says what is in the next, which every
//! zstd decoder passes over, and a zstd frame with a line of JSON for each
//! trace, in the order of their time. So `zstd -dc` gives the lines, and a
//! question about a minute needs the pieces of that minute alone. Pieces are
//! only ever added at the end; of one that was not written whole, nothing is
//! read, and the next takes its place.

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use ruzstd::decoding::StreamingDecoder;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

/// What a piece begins with that says what is in the next, and one that says
/// what a file was made from. Decoders of zstd pass over what begins so.
const ABOUT: [u8; 4] = 0x184D_2A52_u32.to_le_bytes();
const ORIGIN: [u8; 4] = 0x184D_2A53_u32.to_le_bytes();
/// How long the first is without its times, and with its beginning.
const HEAD: usize = 40;
const ORIGIN_HEAD: usize = 24;
/// The most lines and the most of their text in one piece: that much is read
/// for one trace.
const MOST_TEXT: usize = 1 << 20;
const MOST_LINES: usize = 1 << 14;
/// The most text that is unpacked. A line alone may be longer than a piece
/// should be, but not by so much.
const MOST_UNPACKED: u64 = 4 << 20;
/// The longest piece that is believed to be one.
const MOST_PIECE: u32 = 1 << 26;
/// The longest time between the first and the last of a piece that is added
/// as the requests come, so that few pieces are about the same time.
const SPAN: i64 = 10_000_000;

/// One trace: when its request began, in microseconds, and its JSON.
pub type Line = (i64, Vec<u8>);

/// The name of the request a line is about. It is the first thing in it, and
/// made of letters that JSON writes as they are.
fn name(line: &[u8]) -> &[u8] {
    let rest = line.strip_prefix(br#"{"id":""#).unwrap_or_default();
    rest.split(|b| *b == b'"').next().unwrap_or_default()
}

/// The same as a text.
pub fn id(line: &[u8]) -> String {
    String::from_utf8_lossy(name(line)).into_owned()
}

/// Where in time a trace is. No two are at the same place.
pub type Spot = (i64, String);

fn order(a: (i64, &[u8]), b: (i64, &[u8])) -> Ordering {
    a.0.cmp(&b.0).then_with(|| name(a.1).cmp(name(b.1)))
}

/// What is in a piece, and where.
#[derive(Clone, Copy, Debug)]
struct Piece {
    /// Where its times are; what is packed follows them.
    at: u64,
    packed: u32,
    count: u32,
    first: i64,
    last: i64,
}

impl Piece {
    fn read(head: &[u8; HEAD], at: u64) -> Option<Self> {
        let head = head.strip_prefix(&ABOUT)?;
        let (about, times) = head.split_at_checked(20)?;
        let mut numbers = about.as_chunks().0.iter().map(|n| u32::from_le_bytes(*n));
        let (length, packed, count) = (numbers.next()?, numbers.next()?, numbers.next()?);
        let mut times = times.as_chunks().0.iter().map(|n| i64::from_le_bytes(*n));
        let (first, last) = (times.next()?, times.next()?);
        let is_one =
            length == count.checked_mul(4)?.checked_add(HEAD as u32 - 8)? && packed.max(count) <= MOST_PIECE && first <= last;
        is_one.then_some(Self { at: at + HEAD as u64, packed, count, first, last })
    }

    fn end(&self) -> u64 {
        self.at + u64::from(self.count) * 4 + u64::from(self.packed)
    }
}

fn read_at<const N: usize>(file: &File, at: u64) -> io::Result<Option<[u8; N]>> {
    let mut bytes = [0; N];
    match file.read_exact_at(&mut bytes, at) {
        Ok(()) => Ok(Some(bytes)),
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e),
    }
}

/// The pieces of a file that are whole, and where they end.
fn pieces(file: &File) -> io::Result<(Vec<Piece>, u64)> {
    let size = file.metadata()?.len();
    let mut at = if origin(file)?.is_some() { ORIGIN_HEAD as u64 } else { 0 };
    let mut found = Vec::new();
    while let Some(piece) = read_at(file, at)?.and_then(|head| Piece::read(&head, at)).filter(|piece| piece.end() <= size) {
        at = piece.end();
        found.push(piece);
    }
    Ok((found, at))
}

/// How long the file was that this one was made from, and when that was.
fn origin(file: &File) -> io::Result<Option<(u64, i64)>> {
    Ok(read_at::<ORIGIN_HEAD>(file, 0)?.and_then(|head| {
        let (length, at) = head.strip_prefix(&ORIGIN)?.get(4..)?.split_at_checked(8)?;
        Some((u64::from_le_bytes(length.try_into().ok()?), i64::from_le_bytes(at.try_into().ok()?)))
    }))
}

/// Puts lines that are in order into one piece.
fn put(out: &mut Vec<u8>, lines: &[Line]) {
    let (Some((first, _)), Some((last, _))) = (lines.first(), lines.last()) else { return };
    let mut text = Vec::with_capacity(lines.iter().map(|(_, line)| line.len() + 1).sum());
    for (_, line) in lines {
        text.extend_from_slice(line);
        text.push(b'\n');
    }
    let packed = compress_to_vec(&*text, CompressionLevel::Fastest);
    let small = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    out.extend_from_slice(&ABOUT);
    for number in [small(lines.len() * 4 + HEAD - 8), small(packed.len()), small(lines.len()), 0, 0] {
        out.extend_from_slice(&number.to_le_bytes());
    }
    out.extend_from_slice(&first.to_le_bytes());
    out.extend_from_slice(&last.to_le_bytes());
    for (at, _) in lines {
        out.extend_from_slice(&u32::try_from(at - first).unwrap_or(u32::MAX).to_le_bytes());
    }
    out.extend_from_slice(&packed);
}

/// The text of a piece, unless it is not what was written.
fn unpack(packed: &[u8]) -> Option<Vec<u8>> {
    let mut text = Vec::new();
    let mut decoder = StreamingDecoder::new(packed).ok()?;
    Read::by_ref(&mut decoder).take(MOST_UNPACKED).read_to_end(&mut text).ok()?;
    let sum = decoder.decoder.get_checksum_from_data();
    (sum.is_some() && sum == decoder.decoder.get_calculated_checksum()).then_some(text)
}

/// How many of `lines` go into one piece.
fn fitting(lines: &[Line], span: i64) -> usize {
    let first = lines.first().map_or(0, |(at, _)| *at);
    let mut text = 0;
    let fits = |(at, line): &&Line| {
        text += line.len();
        text <= MOST_TEXT && at - first <= span
    };
    lines.iter().take(MOST_LINES).take_while(fits).count().max(1)
}

/// Adds lines, which are put in order, to the file of their hour. Where the
/// file is not there, it is made if it `may_begin`.
///
/// # Errors
/// When it cannot be written. What was added of it then is no part of the
/// file.
pub fn add(path: &Path, lines: &mut [Line], may_begin: bool) -> io::Result<bool> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(may_begin).mode(0o600);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound && !may_begin => return Ok(false),
        Err(e) => return Err(e),
    };
    lines.sort_by(|a, b| order((a.0, &a.1), (b.0, &b.1)));
    let (mut out, mut rest) = (Vec::new(), &*lines);
    while !rest.is_empty() {
        let (piece, after) = rest.split_at(fitting(rest, SPAN));
        put(&mut out, piece);
        rest = after;
    }
    let end = pieces(&file)?.1;
    file.write_all_at(&out, end)?;
    // After what was not written whole there may be more of it.
    file.set_len(end + out.len() as u64)?;
    Ok(true)
}

/// A piece in memory, and which of its lines are still to come.
struct Open {
    text: Rc<[u8]>,
    /// Each with its time, from the one that comes last to the next.
    lines: Vec<(i64, std::ops::Range<usize>)>,
    source: usize,
    is_forward: bool,
}

impl Open {
    fn next(&self) -> (i64, &[u8]) {
        self.lines.last().map_or((0, b""), |(at, range)| (*at, self.text.get(range.clone()).unwrap_or_default()))
    }
}

impl PartialEq for Open {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Open {}

impl PartialOrd for Open {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Open {
    fn cmp(&self, other: &Self) -> Ordering {
        let by_time = order(self.next(), other.next());
        if self.is_forward { by_time.reverse() } else { by_time }
    }
}

/// What is looked through.
#[derive(Clone, Debug)]
pub struct Window {
    /// From when.
    pub from: i64,
    /// Until before when.
    pub to: i64,
    /// What comes after this alone, in the direction that is gone.
    pub after: Option<Spot>,
    /// From the oldest to the newest.
    pub is_forward: bool,
}

impl Window {
    fn has(&self, at: i64, line: &[u8]) -> bool {
        let is_past = self.after.as_ref().is_none_or(|(time, id)| {
            let side = at.cmp(time).then_with(|| name(line).cmp(id.as_bytes()));
            side == if self.is_forward { Ordering::Greater } else { Ordering::Less }
        });
        (self.from..self.to).contains(&at) && is_past
    }

    /// Whether something between these times may be in it.
    pub fn meets(&self, first: i64, last: i64) -> bool {
        let time = self.after.as_ref().map(|(time, _)| *time);
        let (from, to) = match (time, self.is_forward) {
            (Some(time), true) => (self.from.max(time), self.to),
            (Some(time), false) => (self.from, self.to.min(time.saturating_add(1))),
            (None, _) => (self.from, self.to),
        };
        first < to && last >= from
    }
}

/// The lines of some files in the order of their time. Only those pieces are
/// in memory that are about the time that is looked at.
pub struct Scan<'a> {
    window: &'a Window,
    files: Vec<File>,
    /// Which are still to be read, the next of them last.
    waiting: Vec<(Piece, usize)>,
    open: BinaryHeap<Open>,
    /// How much text has been read, in bytes.
    pub read: usize,
    /// How many pieces could not be.
    pub damaged: usize,
}

impl<'a> Scan<'a> {
    /// Looks through the files at `paths`. One that is gone has nothing.
    ///
    /// # Errors
    /// When one cannot be read.
    pub fn new(paths: &[PathBuf], window: &'a Window) -> io::Result<Self> {
        let (mut files, mut waiting) = (Vec::new(), Vec::new());
        for path in paths {
            // Each keeps its place, by which it is told whose a line is.
            let file = match File::open(path) {
                Ok(file) => file,
                Err(e) if e.kind() == ErrorKind::NotFound => File::open("/dev/null")?,
                Err(e) => return Err(e),
            };
            let found = pieces(&file)?.0;
            waiting.extend(found.into_iter().filter(|p| window.meets(p.first, p.last)).map(|piece| (piece, files.len())));
            files.push(file);
        }
        if window.is_forward {
            waiting.sort_by_key(|(piece, _)| std::cmp::Reverse(piece.first));
        } else {
            waiting.sort_by_key(|(piece, _)| piece.last);
        }
        Ok(Self { window, files, waiting, open: BinaryHeap::new(), read: 0, damaged: 0 })
    }

    fn load(&mut self, piece: Piece, source: usize) -> io::Result<()> {
        let Some(file) = self.files.get(source) else { return Ok(()) };
        let (times, packed) = (piece.count as usize * 4, piece.packed as usize);
        let mut bytes = vec![0; times + packed];
        file.read_exact_at(&mut bytes, piece.at)?;
        let (times, packed) = bytes.split_at(times);
        let Some(text) = unpack(packed) else {
            self.damaged += 1;
            return Ok(());
        };
        self.read += text.len();
        let (mut lines, mut start) = (Vec::new(), 0);
        for (time, line) in times.as_chunks().0.iter().zip(text.split(|b| *b == b'\n')) {
            let at = piece.first + i64::from(u32::from_le_bytes(*time));
            if self.window.has(at, line) {
                lines.push((at, start..start + line.len()));
            }
            start += line.len() + 1;
        }
        if self.window.is_forward {
            lines.reverse();
        }
        if !lines.is_empty() {
            self.open.push(Open { text: text.into(), lines, source, is_forward: self.window.is_forward });
        }
        Ok(())
    }

    /// The next line, and from which of the files it is.
    ///
    /// # Errors
    /// When a file cannot be read.
    pub fn step(&mut self) -> io::Result<Option<(Line, usize)>> {
        while let Some((piece, source)) = self.waiting.last().copied() {
            let is_later = self.open.peek().is_some_and(|open| {
                let at = open.next().0;
                if self.window.is_forward { piece.first > at } else { piece.last < at }
            });
            if is_later {
                break;
            }
            self.waiting.pop();
            self.load(piece, source)?;
        }
        let Some(mut next) = self.open.pop() else { return Ok(None) };
        let (at, line) = next.next();
        let found = ((at, line.to_vec()), next.source);
        next.lines.pop();
        if !next.lines.is_empty() {
            self.open.push(next);
        }
        Ok(Some(found))
    }
}

/// Everything there is, from the oldest.
pub const ALL: Window = Window { from: i64::MIN, to: i64::MAX, after: None, is_forward: true };

/// Writes the lines of the file at `from` in order and in large pieces to one
/// at `to`, which is there whole or not at all.
///
/// # Errors
/// When that cannot be done.
pub fn pack(from: &Path, to: &Path, now: i64) -> io::Result<()> {
    let dir = to.parent().ok_or(ErrorKind::InvalidInput)?;
    fs::create_dir_all(dir)?;
    let partial = to.with_extension("partial");
    let done =
        write_packed(from, &partial, now).and_then(|()| fs::rename(&partial, to)).and_then(|()| File::open(dir)?.sync_all());
    done.inspect_err(|_| {
        let _ = fs::remove_file(&partial);
    })
}

fn write_packed(from: &Path, partial: &Path, now: i64) -> io::Result<()> {
    // What is added meanwhile makes it longer than it is said to have been.
    let length = fs::metadata(from)?.len();
    let mut scan = Scan::new(&[from.to_owned()], &ALL)?;
    let mut file = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(partial)?;
    let mut head = ORIGIN.to_vec();
    head.extend_from_slice(&(ORIGIN_HEAD as u32 - 8).to_le_bytes());
    head.extend_from_slice(&length.to_le_bytes());
    head.extend_from_slice(&now.to_le_bytes());
    file.write_all(&head)?;
    let (mut lines, mut text) = (Vec::new(), 0);
    loop {
        let next = scan.step()?.map(|(line, _)| line);
        let length = next.as_ref().map_or(MOST_TEXT, |(_, line)| line.len());
        if !lines.is_empty() && (text + length > MOST_TEXT || lines.len() >= MOST_LINES) {
            let mut out = Vec::new();
            put(&mut out, &lines);
            file.write_all(&out)?;
            (lines, text) = (Vec::new(), 0);
        }
        let Some(line) = next else { break };
        text += length;
        lines.push(line);
    }
    file.sync_all()
}

/// What a packed file is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Packed {
    /// How long the file was that it was made from.
    pub from: u64,
    /// When.
    pub at: i64,
    /// How many traces it has.
    pub count: i64,
}

/// What the file at `path` is, if it is a packed one.
///
/// # Errors
/// When it cannot be read.
pub fn packed(path: &Path) -> io::Result<Option<Packed>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let Some((from, at)) = origin(&file)? else { return Ok(None) };
    let count = pieces(&file)?.0.iter().map(|piece| i64::from(piece.count)).sum();
    Ok(Some(Packed { from, at, count }))
}

/// A packed file that is sent to somebody, a part at a time.
#[derive(Debug)]
pub struct Parcel {
    file: File,
    pieces: Vec<Piece>,
    /// How long it is.
    pub size: u64,
}

impl Parcel {
    /// Opens the file at `path`.
    ///
    /// # Errors
    /// When it cannot be read.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        Ok(Self { pieces: pieces(&file)?.0, size: file.metadata()?.len(), file })
    }

    /// What is from `at` on, at most `most` bytes of it.
    ///
    /// # Errors
    /// When it cannot be read.
    pub fn bytes(&self, at: u64, most: usize) -> io::Result<Vec<u8>> {
        let mut bytes = vec![0; most.min(usize::try_from(self.size.saturating_sub(at)).unwrap_or(most))];
        self.file.read_exact_at(&mut bytes, at)?;
        Ok(bytes)
    }

    /// The lines of its `n`th piece, if it has so many.
    ///
    /// # Errors
    /// When it cannot be read, or is damaged.
    pub fn lines(&self, n: usize) -> io::Result<Option<Vec<u8>>> {
        let Some(piece) = self.pieces.get(n) else { return Ok(None) };
        let mut packed = vec![0; piece.packed as usize];
        self.file.read_exact_at(&mut packed, piece.at + u64::from(piece.count) * 4)?;
        unpack(&packed).map(Some).ok_or_else(|| ErrorKind::InvalidData.into())
    }
}

/// The files below `dir`, at most `deep` directories down, with their sizes.
///
/// # Errors
/// When a directory cannot be read.
pub fn files(dir: &Path, deep: usize) -> io::Result<Vec<(PathBuf, u64)>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry?;
        // One may be removed meanwhile, and a link is none of ours.
        let Ok(about) = entry.metadata() else { continue };
        if about.is_file() {
            found.push((entry.path(), about.len()));
        } else if about.is_dir() && deep > 0 {
            found.extend(files(&entry.path(), deep - 1)?);
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch;

    fn line(at: i64, name: &str) -> Line {
        (at, format!(r#"{{"id":"{name}","path":"/{at}"}}"#).into_bytes())
    }

    fn names(paths: &[PathBuf], window: &Window) -> io::Result<Vec<String>> {
        let mut scan = Scan::new(paths, window)?;
        let mut found = Vec::new();
        while let Some(((_, line), source)) = scan.step()? {
            found.push(format!("{}{source}", id(&line)));
        }
        Ok(found)
    }

    #[test]
    fn lines_come_in_order_whatever_piece_and_file_they_are_in() -> beerus::Result<()> {
        let dir = scratch::Dir::new()?;
        let (one, two) = (dir.path().join("one"), dir.path().join("two"));
        assert!(!add(&one, &mut [line(1, "x")], false)? && !one.exists());
        add(&one, &mut [line(30_000_000, "e"), line(1, "a"), line(5, "c")], true)?;
        add(&one, &mut [line(40_000_000, "f"), line(5, "b")], false)?;
        add(&two, &mut [line(7, "d")], true)?;
        let all = [one.clone(), dir.path().join("none"), two];
        assert_eq!(names(&all, &ALL)?, ["a0", "b0", "c0", "d2", "e0", "f0"]);
        let back = Window { is_forward: false, ..ALL };
        assert_eq!(names(&all, &back)?, ["f0", "e0", "d2", "c0", "b0", "a0"]);
        assert_eq!(names(&all, &Window { from: 5, to: 30_000_000, ..back.clone() })?, ["d2", "c0", "b0"]);
        assert_eq!(names(&all, &Window { after: Some((5, "c".into())), ..back })?, ["b0", "a0"]);
        assert_eq!(names(&all, &Window { after: Some((5, "b".into())), ..ALL })?, ["c0", "d2", "e0", "f0"]);
        // Only what is about that time is read.
        let late = Window { from: 35_000_000, ..ALL };
        let mut scan = Scan::new(&all, &late)?;
        assert!(scan.step()?.is_some() && scan.step()?.is_none());
        assert!(scan.read < 50, "{}", scan.read);
        Ok(())
    }

    #[test]
    fn what_was_not_written_whole_is_no_part_of_a_file() -> beerus::Result<()> {
        let dir = scratch::Dir::new()?;
        let paths = [dir.path().join("one")];
        let [one] = &paths;
        add(one, &mut [line(1, "a")], true)?;
        let whole = fs::read(one)?;
        add(one, &mut [line(2, "b")], false)?;
        let both = fs::read(one)?;
        for length in whole.len()..both.len() {
            fs::write(one, both.get(..length).unwrap_or_default())?;
            assert_eq!(names(&paths, &ALL)?, ["a0"], "{length}");
        }
        add(one, &mut [line(3, "c")], false)?;
        assert_eq!(names(&paths, &ALL)?, ["a0", "c0"]);
        // Nor does one that is damaged hide the others.
        let mut damaged = both;
        let middle = HEAD + 4 + 9;
        damaged.iter_mut().skip(middle).take(8).for_each(|byte| *byte = 0xff);
        fs::write(one, damaged)?;
        let mut scan = Scan::new(&paths, &ALL)?;
        assert!(scan.step()?.is_some_and(|((at, _), _)| at == 2) && scan.damaged == 1);
        Ok(())
    }

    #[test]
    fn a_packed_file_has_the_same_lines_in_fewer_pieces() -> beerus::Result<()> {
        let dir = scratch::Dir::new()?;
        let (live, to) = (dir.path().join("live"), dir.path().join("2026").join("packed.zst"));
        for second in (0..20).rev() {
            add(&live, &mut [line(second * 60_000_000, &format!("{second:02}"))], true)?;
        }
        pack(&live, &to, 9)?;
        assert_eq!(names(std::slice::from_ref(&to), &ALL)?, names(std::slice::from_ref(&live), &ALL)?);
        assert_eq!(packed(&to)?, Some(Packed { from: fs::metadata(&live)?.len(), at: 9, count: 20 }));
        assert_eq!((pieces(&File::open(&live)?)?.0.len(), pieces(&File::open(&to)?)?.0.len()), (20, 1));
        assert_eq!((packed(&live)?, packed(&dir.path().join("none"))?), (None, None));
        let found = files(dir.path(), 1)?;
        assert!(found.iter().any(|(path, _)| *path == to) && found.len() == 2, "{found:?}");
        let parcel = Parcel::open(&to)?;
        assert_eq!([parcel.bytes(0, 9)?, parcel.bytes(9, 1 << 20)?].concat(), fs::read(&to)?);
        let lines = parcel.lines(0)?.unwrap_or_default();
        assert!(lines.ends_with(b"}\n") && lines.split(|b| *b == b'\n').count() == 21 && parcel.lines(1)?.is_none());
        // Any decoder of zstd gives the lines and nothing else.
        let (file, mut text, mut rest) = (fs::read(&to)?, Vec::new(), 0);
        for piece in pieces(&File::open(&to)?)?.0 {
            let packed = file.get(piece.at as usize + piece.count as usize * 4..piece.end() as usize).unwrap_or_default();
            StreamingDecoder::new(packed).map_err(io::Error::other)?.read_to_end(&mut text)?;
            rest += packed.len();
        }
        assert!(rest < file.len() && text.split(|b| *b == b'\n').filter(|line| !line.is_empty()).count() == 20);
        Ok(())
    }

    #[test]
    fn a_piece_is_of_a_short_time_and_not_too_large() {
        let lines: Vec<Line> = (0..100).map(|n| line(n * 1_000_000, "a")).collect();
        assert_eq!((fitting(&lines, SPAN), fitting(&lines, i64::MAX), fitting(&[], SPAN)), (11, 100, 1));
        let large = [(0, vec![b'a'; MOST_TEXT + 1]), line(1, "b")];
        assert_eq!(fitting(&large, SPAN), 1);
    }
}
