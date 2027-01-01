// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A file out of a `multipart/form-data` body.

use beerus::{Error, Result};

use crate::domain::fail::invalid;

/// A file a form carries.
#[derive(Clone, Debug, PartialEq)]
pub struct Upload {
    /// What the browser calls it, without the directories it may name.
    pub name: String,
    /// What is in it.
    pub content: Vec<u8>,
}

/// The most parts a form may have.
const PARTS: usize = 16;
/// The most the head of a part may take.
const HEAD: usize = 8 * 1024;

fn find(text: &[u8], wanted: &[u8]) -> Option<usize> {
    text.windows(wanted.len()).position(|window| window == wanted)
}

/// Splits `text` around the first `at`.
fn split<'a>(text: &'a [u8], at: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let start = find(text, at)?;
    Some((text.get(..start)?, text.get(start + at.len()..)?))
}

/// A parameter of a header such as `form-data; name="file"`.
fn parameter(header: &str, wanted: &str) -> Option<String> {
    let mut rest = header.split_once(';')?.1;
    loop {
        let (name, after) = rest.split_once('=')?;
        let after = after.trim_start();
        let (value, left) = match after.strip_prefix('"') {
            Some(quoted) => {
                let (mut value, mut end, mut is_escaped) = (String::new(), None, false);
                for (at, c) in quoted.char_indices() {
                    match c {
                        '"' if !is_escaped => {
                            end = Some(at + 1);
                            break;
                        }
                        '\\' if !is_escaped => is_escaped = true,
                        c => {
                            value.push(c);
                            is_escaped = false;
                        }
                    }
                }
                (value, quoted.get(end?..)?.trim_start())
            }
            None => {
                let (value, left) = after.split_once(';').map_or((after, ""), |(v, l)| (v, l));
                (value.trim().to_owned(), left)
            }
        };
        if name.trim().eq_ignore_ascii_case(wanted) {
            return Some(value);
        }
        rest = left.strip_prefix(';').unwrap_or(left);
    }
}

/// Reads a form as it arrives, and gives out what is in one file of it.
#[derive(Debug)]
pub struct Incoming {
    field: &'static str,
    /// What is before each part and after the last.
    between: Vec<u8>,
    held: Vec<u8>,
    state: State,
    parts: usize,
    /// What the browser calls the file, once its head has been read.
    pub name: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    Start,
    Head,
    /// In a part; whether it is the one that is wanted.
    Content(bool),
    /// The file has ended.
    Done,
}

fn malformed() -> Error {
    invalid("the form could not be read")
}

impl Incoming {
    /// A form of this type, whose file called `field` is wanted.
    ///
    /// # Errors
    /// [`Code::INVALID`](beerus::Code::INVALID) when it is of another type.
    pub fn new(content_type: Option<&str>, field: &'static str) -> Result<Self> {
        let boundary = content_type.and_then(|t| parameter(t, "boundary")).filter(|b| !b.is_empty() && b.len() <= 70);
        let between = format!("\r\n--{}", boundary.ok_or_else(malformed)?).into_bytes();
        // The first boundary has no line before it.
        Ok(Self { field, between, held: b"\r\n".to_vec(), state: State::Start, parts: 0, name: None })
    }

    /// Takes more of it, and adds what belongs to the file to `out`.
    ///
    /// # Errors
    /// [`Code::INVALID`](beerus::Code::INVALID) when it is no such form.
    pub fn push(&mut self, more: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if self.state == State::Done {
            return Ok(());
        }
        self.held.extend_from_slice(more);
        while self.step(out)? {}
        Ok(())
    }

    /// One step; false when it takes more to go on.
    fn step(&mut self, out: &mut Vec<u8>) -> Result<bool> {
        match self.state {
            State::Done => return Ok(false),
            State::Start => {
                if self.held.len() < self.between.len() {
                    return Ok(false);
                }
                self.held = self.held.strip_prefix(self.between.as_slice()).ok_or_else(malformed)?.to_vec();
                self.state = State::Head;
            }
            State::Head => {
                let Some((head, rest)) = split(&self.held, b"\r\n\r\n") else {
                    if self.held.starts_with(b"--") || self.held.len() > HEAD {
                        return Err(invalid(format!("the form has no file called {:?}", self.field)));
                    }
                    return Ok(false);
                };
                let (is_wanted, name) = self.about(head)?;
                self.held = rest.to_vec();
                self.parts += 1;
                if self.parts > PARTS {
                    return Err(malformed());
                }
                if is_wanted {
                    self.name = Some(name);
                }
                self.state = State::Content(is_wanted);
            }
            State::Content(is_wanted) => {
                let end = find(&self.held, &self.between);
                // The boundary may have begun in what is held.
                let whole = end.unwrap_or_else(|| (self.held.len() + 1).saturating_sub(self.between.len()));
                let content = self.held.drain(..whole);
                if is_wanted {
                    out.extend(content);
                } else {
                    drop(content);
                }
                if end.is_none() {
                    return Ok(false);
                }
                self.held.drain(..self.between.len());
                self.state = if is_wanted { State::Done } else { State::Head };
            }
        }
        Ok(true)
    }

    /// Whether a part is the wanted one, and the name of its file.
    fn about(&self, head: &[u8]) -> Result<(bool, String)> {
        let head = std::str::from_utf8(head).map_err(|_| malformed())?;
        let mut lines = head.lines().filter_map(|line| line.split_once(':'));
        let about = lines.find(|(name, _)| name.trim().eq_ignore_ascii_case("content-disposition"));
        let (_, about) = about.ok_or_else(malformed)?;
        let name = parameter(about, "filename").unwrap_or_default();
        let name = name.rsplit(['/', '\\']).next().unwrap_or_default().to_owned();
        Ok((parameter(about, "name").as_deref() == Some(self.field), name))
    }

    /// Whether all of the file has been given out.
    ///
    /// # Errors
    /// [`Code::INVALID`](beerus::Code::INVALID) when it has not.
    pub fn finish(self) -> Result<String> {
        if self.state == State::Done { Ok(self.name.unwrap_or_default()) } else { Err(malformed()) }
    }
}

/// The file the form calls `field`, when the whole form is here.
///
/// # Errors
/// [`Code::INVALID`](beerus::Code::INVALID) when the body is no such form, or
/// has no such file.
pub fn file(content_type: Option<&str>, body: &[u8], field: &'static str) -> Result<Upload> {
    let (mut form, mut content) = (Incoming::new(content_type, field)?, Vec::new());
    form.push(body, &mut content)?;
    Ok(Upload { name: form.finish()?, content })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TYPE: &str = "multipart/form-data; boundary=\"x y\"";

    fn form(disposition: &str, content: &str) -> String {
        format!(
            "--x y\r\ncontent-disposition: form-data; name=other\r\n\r\n1\r\n--x y\r\nContent-Disposition: {disposition}\r\n\
                 content-type: a/b\r\n\r\n{content}\r\n--x y--\r\n"
        )
    }

    #[test]
    fn a_file_comes_out_as_it_went_in() -> Result<()> {
        let content = "a\r\n--x\r\n\r\nb\r\n";
        for (disposition, name) in [
            (r#"form-data; name="file"; filename="a.crt""#, "a.crt"),
            (r#"form-data; filename="C:\\certs\\a.crt"; name=file"#, "a.crt"),
            (r#"form-data; name="file"; filename="../../etc/a.crt""#, "a.crt"),
            (r#"form-data; name="file"; filename="a\"; name=\"b.crt""#, "a\"; name=\"b.crt"),
            (r#"form-data; name="file""#, ""),
        ] {
            let found = file(Some(TYPE), form(disposition, content).as_bytes(), "file")?;
            assert_eq!(found, Upload { name: name.into(), content: content.into() }, "{disposition}");
            // However it is cut up on its way.
            for size in [1, 2, 3, 7, 50] {
                let (mut form, mut content) = (Incoming::new(Some(TYPE), "file")?, Vec::new());
                let body = self::form(disposition, "a\r\n--x\r\n\r\nb\r\n");
                body.as_bytes().chunks(size).try_for_each(|part| form.push(part, &mut content))?;
                assert_eq!(Upload { name: form.finish()?, content }, found, "{disposition} by {size}");
            }
        }
        Ok(())
    }

    #[test]
    fn what_is_no_form_is_refused() {
        let good = form(r#"form-data; name="file""#, "x");
        let cut: String = good.chars().take(good.len() - 12).collect();
        for (content_type, body) in [
            (None, good.as_str()),
            (Some("multipart/form-data"), &good),
            (Some("multipart/form-data; boundary="), &good),
            (Some("multipart/form-data; boundary=z"), &good),
            (Some(TYPE), ""),
            (Some(TYPE), "--x y--"),
            (Some(TYPE), "--x y"),
            (Some(TYPE), &cut),
            (Some(TYPE), &"--x y\r\ncontent-disposition: form-data; name=a\r\n\r\n\r\n".repeat(40)),
        ] {
            assert!(file(content_type, body.as_bytes(), "file").is_err(), "{content_type:?} {body:?}");
        }
    }
}
