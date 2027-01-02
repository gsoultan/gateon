// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What somebody else says of requests that the firewall let through.
//!
//! They are on another host, and are not believed beyond what they were
//! asked.

use beerus::Result;
use kinetio_http::json::{Number, Value, from_slice, to_vec};

use super::fail::invalid;

const LABEL: usize = 32;
const REASON: usize = 240;

/// What is said of one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// Which one: the number it was sent with.
    pub id: String,
    /// What kind of attack it is.
    pub label: String,
    /// How sure they are, from 1 to 100.
    pub score: u32,
    /// Why, for who reads it.
    pub reason: String,
}

/// What can be shown of a text that somebody else wrote.
pub fn printable(text: &str, most: usize) -> String {
    let text: String = text.chars().map(|c| if c.is_control() || c == char::REPLACEMENT_CHARACTER { ' ' } else { c }).collect();
    let text = text.trim();
    text.get(..text.floor_char_boundary(most)).unwrap_or_default().to_owned()
}

fn label(text: &str) -> String {
    let is_good = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-';
    let is_one = !text.is_empty() && text.len() <= LABEL && text.bytes().all(is_good);
    if is_one { text } else { "unlabelled" }.to_owned()
}

/// An answer with all of them.
pub fn written(all: &[Verdict]) -> Vec<u8> {
    let text = |name: &str, text: &str| (name.to_owned(), Value::String(text.to_owned()));
    let one = |of: &Verdict| {
        let score = Value::Number(Number::Int(of.score.into()));
        Value::Object(vec![text("id", &of.id), text("label", &of.label), ("score".into(), score), text("reason", &of.reason)])
    };
    to_vec(&Value::Object(vec![("verdicts".into(), Value::Array(all.iter().map(one).collect()))]))
}

/// Reads an answer.
///
/// # Errors
/// When it is none.
pub fn read(answer: &[u8]) -> Result<Vec<Verdict>> {
    let unread = || invalid("the worker's answer could not be read");
    let answer: Value = from_slice(answer).map_err(|_| unread())?;
    let Some(all) = answer.get("verdicts") else { return Err(unread()) };
    if matches!(all, Value::Null) {
        return Ok(Vec::new());
    }
    let text = |of: &Value, name: &str| of.get(name).and_then(Value::as_str).unwrap_or_default().to_owned();
    let score = |of: &Value| of.get("score")?.as_number()?.as_u64();
    let one = |of: &Value| Verdict {
        id: text(of, "id"),
        label: label(&text(of, "label")),
        score: u32::try_from(score(of).unwrap_or(1).clamp(1, 100)).unwrap_or(1),
        reason: printable(&text(of, "reason"), REASON),
    };
    Ok(all.as_array().ok_or_else(unread)?.iter().map(one).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_somebody_else_says_is_cut_to_what_can_be_shown() -> Result<()> {
        let long = "ä".repeat(200);
        let said = format!(
            r#"{{"verdicts": [{{"id": "1", "label": "sqli", "score": 80, "reason": " a\n<b> "}},
                {{"id": "2", "label": "SQL injection", "score": 900, "reason": "{long}"}}, {{"id": "3", "score": -4}}, 7]}}"#
        );
        let all = read(said.as_bytes())?;
        let told: Vec<_> = all.iter().map(|one| (one.id.as_str(), one.label.as_str(), one.score, one.reason.as_str())).collect();
        let cut = "ä".repeat(120);
        let expected = [
            ("1", "sqli", 80, "a <b>"),
            ("2", "unlabelled", 100, cut.as_str()),
            ("3", "unlabelled", 1, ""),
            ("", "unlabelled", 1, ""),
        ];
        assert_eq!(told, expected);
        Ok(())
    }

    #[test]
    fn an_answer_is_read_as_it_was_written() -> Result<()> {
        let all = ["1", "2"].map(|id| Verdict { id: id.into(), label: "sqli".into(), score: 90, reason: "\"a\" ä".into() });
        assert_eq!(read(&written(&all))?, all);
        assert_eq!(written(&[]), br#"{"verdicts":[]}"#);
        Ok(())
    }

    #[test]
    fn what_is_no_answer_is_said_to_be_none() -> Result<()> {
        assert!(read(br#"{"verdicts": null}"#)?.is_empty());
        for said in ["", "<html>", "[]", "{}", r#"{"verdicts": 1}"#] {
            assert!(read(said.as_bytes()).is_err(), "{said}");
        }
        Ok(())
    }
}
