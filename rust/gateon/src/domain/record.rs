// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A line of the gateway's log.

use std::fmt::{Display, Write as _};

use beerus::log::Level;
use gateon_proto::v1::LogConfig;
use kinetio_http::json::to_string;

/// The most characters of a value: a client may have chosen it.
const MOST: usize = 4096;

/// How lines are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// `time=… level=INFO msg=…`.
    Text,
    /// An object.
    Json,
}

/// The least level written, and how, by the settings. What they do not say
/// is decided by whether this is production.
pub fn rules(config: Option<&LogConfig>, is_production: bool) -> (Level, Form) {
    let usual = LogConfig::default();
    let config = config.unwrap_or(&usual);
    let level = match config.level.trim().to_ascii_lowercase().as_str() {
        "debug" => Level::Debug,
        "warn" | "warning" => Level::Warn,
        "error" => Level::Error,
        _ => Level::Info,
    };
    let form = match config.format.trim().to_ascii_lowercase().as_str() {
        "json" => Form::Json,
        "text" => Form::Text,
        _ if is_production && !config.development => Form::Json,
        _ => Form::Text,
    };
    (level, form)
}

/// A line, without its end. Nothing in a value can begin another.
pub fn line(form: Form, time: &str, level: Level, message: &str, about: &[(&str, &dyn Display)]) -> String {
    let (time, level) = (Some(("time", time.to_owned())), Some(("level", level.to_string())));
    let about = about.iter().map(|(name, value)| (*name, value.to_string()));
    let fields = time.into_iter().chain(level).chain([("msg", message.to_owned())]).chain(about);
    let mut line = String::with_capacity(160);
    for (name, value) in fields {
        let value = match value.char_indices().nth(MOST).and_then(|(at, _)| value.get(..at)) {
            Some(start) => format!("{start}…"),
            None => value,
        };
        line.push(match (form, line.is_empty()) {
            (Form::Json, true) => '{',
            (Form::Json, false) => ',',
            (Form::Text, _) => ' ',
        });
        // Writing to a string does not fail.
        let _ = match form {
            Form::Json => write!(line, "{}:{}", to_string(name), to_string(&value)),
            Form::Text if is_plain(&value) => write!(line, "{name}={value}"),
            Form::Text => write!(line, "{name}={}", to_string(&value)),
        };
    }
    if form == Form::Json {
        line.push('}');
        return line;
    }
    line.trim_start().to_owned()
}

fn is_plain(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'=' | b'\\'))
}

#[cfg(test)]
mod tests {
    use kinetio_http::json::{Value, from_slice};

    use super::*;

    #[test]
    fn a_value_cannot_forge_a_line_or_a_field() {
        let forged = "x\n{\"level\":\"ERROR\"}\u{2028} level=ERROR \"q\" \\";
        let about: [(&str, &dyn Display); 2] = [("path", &forged), ("status", &200)];
        let text = line(Form::Text, "T", Level::Info, "it is so", &about);
        assert!(text.starts_with(r#"time=T level=INFO msg="it is so" path="x\n"#), "{text}");
        assert!(text.ends_with(" status=200") && !text.contains('\n'), "{text}");
        let json = line(Form::Json, "T", Level::Warn, "it is so", &about);
        assert!(!json.contains('\n'), "{json}");
        let read: Option<Value> = from_slice(json.as_bytes()).ok();
        let said = |name: &str| read.as_ref().and_then(|v| v.get(name)).and_then(|v| v.as_str().map(str::to_owned));
        assert_eq!((said("level").as_deref(), said("path").as_deref()), (Some("WARN"), Some(forged)));
    }

    #[test]
    fn a_long_value_is_cut() {
        let long = "é".repeat(MOST + 1);
        let text = line(Form::Text, "T", Level::Info, "m", &[("v", &long)]);
        assert_eq!(text.matches('é').count(), MOST);
        assert!(text.ends_with("…\""));
    }

    #[test]
    fn the_settings_say_what_is_written_and_how() {
        let config = |level: &str, format: &str, development| LogConfig {
            level: level.into(),
            format: format.into(),
            development,
            ..LogConfig::default()
        };
        for (config, is_production, expected) in [
            (None, false, (Level::Info, Form::Text)),
            (None, true, (Level::Info, Form::Json)),
            (Some(config("DEBUG", "", true)), true, (Level::Debug, Form::Text)),
            (Some(config("warn", "json", true)), false, (Level::Warn, Form::Json)),
            (Some(config("error", "text", false)), true, (Level::Error, Form::Text)),
        ] {
            assert_eq!(rules(config.as_ref(), is_production), expected);
        }
    }
}
