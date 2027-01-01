// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! JSON that everybody reads in the same way.

use std::collections::HashSet;

use kinetio_http::json::Value;

/// Whether two members have one name, or names that differ in capitals only:
/// some parsers take the first, some the last, and some do not tell them
/// apart.
pub fn has_twins(members: &[(String, Value)]) -> bool {
    if members.len() < 16 {
        let mut rest = members;
        while let Some(((name, _), after)) = rest.split_first() {
            if after.iter().any(|(of, _)| of.len() == name.len() && of.eq_ignore_ascii_case(name)) {
                return true;
            }
            rest = after;
        }
        // Capitals beyond ASCII are rare enough to be looked at only if there
        // are any.
        if members.iter().all(|(name, _)| name.is_ascii()) {
            return false;
        }
    }
    let mut seen = HashSet::with_capacity(members.len());
    !members.iter().all(|(name, _)| seen.insert(folded(name)))
}

/// A name without capitals, as Go's parser compares them: it takes the long
/// s for an s, and the sign of Kelvin for a k.
fn folded(name: &str) -> String {
    name.chars().flat_map(char::to_lowercase).map(|c| if c == '\u{17f}' { 's' } else { c }).collect()
}

/// Whether there are twins anywhere in a value.
pub fn is_ambiguous(value: &Value) -> bool {
    match value {
        Value::Array(all) => all.iter().any(is_ambiguous),
        Value::Object(members) => has_twins(members) || members.iter().any(|(_, value)| is_ambiguous(value)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use kinetio_http::json::{Error, from_slice};

    use super::*;

    #[test]
    fn a_name_is_there_once() -> Result<(), Error> {
        let many: String = (0..40).map(|n| format!("\"k{n}\":{n},")).collect();
        for (text, is_twice) in [
            (r#"{"a":1,"b":{"a":1}}"#.to_owned(), false),
            (r#"{"a":1,"a":1}"#.into(), true),
            (r#"{"role":1,"Role":1}"#.into(), true),
            (r#"[{"a":{"b":1,"B":2}}]"#.into(), true),
            (r#"{"a":1,"\u0061":1}"#.into(), true),
            ("{\"role\":1,\"ro\u{212a}e\":1,\"users\":1,\"user\u{17f}\":2}".into(), true),
            (format!("{{{many}\"x\":1}}"), false),
            (format!("{{{many}\"K7\":1}}"), true),
        ] {
            assert_eq!(is_ambiguous(&from_slice(text.as_bytes())?), is_twice, "{text}");
        }
        Ok(())
    }
}
