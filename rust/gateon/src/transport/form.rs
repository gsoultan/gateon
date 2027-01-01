// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A file out of a `multipart/form-data` body.

use beerus::Result;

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

/// The file the form calls `field`.
///
/// # Errors
/// [`Code::INVALID`](beerus::Code::INVALID) when the body is no such form, or
/// has no such file.
pub fn file(content_type: Option<&str>, body: &[u8], field: &str) -> Result<Upload> {
    let malformed = || invalid("the form could not be read");
    let boundary = content_type.and_then(|t| parameter(t, "boundary")).filter(|b| !b.is_empty() && b.len() <= 70);
    let boundary = format!("--{}", boundary.ok_or_else(malformed)?);
    let between = format!("\r\n{boundary}");
    let mut rest = body.strip_prefix(boundary.as_bytes()).ok_or_else(malformed)?;
    for _ in 0..PARTS {
        if rest.starts_with(b"--") {
            break;
        }
        let (head, after) = split(rest, b"\r\n\r\n").ok_or_else(malformed)?;
        let (content, next) = split(after, between.as_bytes()).ok_or_else(malformed)?;
        rest = next;
        let head = std::str::from_utf8(head).map_err(|_| malformed())?;
        let about = head.lines().filter_map(|line| line.split_once(':'));
        let about = about.into_iter().find(|(name, _)| name.trim().eq_ignore_ascii_case("content-disposition"));
        let Some((_, about)) = about else { return Err(malformed()) };
        if parameter(about, "name").as_deref() != Some(field) {
            continue;
        }
        let name = parameter(about, "filename").unwrap_or_default();
        let name = name.rsplit(['/', '\\']).next().unwrap_or_default().to_owned();
        return Ok(Upload { name, content: content.to_vec() });
    }
    Err(invalid(format!("the form has no file called {field:?}")))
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
