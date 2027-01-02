// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the environment says of a collector of OpenTelemetry traces, in the
//! variables that every program with OpenTelemetry reads.

use beerus::Result;
use beerus::httpx::percent_decode;

use crate::domain::fail::invalid;
use crate::domain::settings::is_span_collector;

const ENDPOINT: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";
const HEADERS: &str = "OTEL_EXPORTER_OTLP_HEADERS";

/// Where traces are sent, before what the settings say.
#[derive(Clone, Default)]
pub struct SpanEnv {
    /// The collector's address.
    pub to: Option<String>,
    /// What it wants to hear with them. Only the environment says it, for it
    /// is mostly a key.
    pub headers: Vec<(String, String)>,
    /// What this gateway is called there.
    pub service: Option<String>,
}

impl std::fmt::Debug for SpanEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpanEnv").field("service", &self.service).finish_non_exhaustive()
    }
}

/// A header such as `api-key=abc`, whose value may be percent-encoded.
fn header(said: &str) -> Option<(String, String)> {
    let (name, value) = said.split_once('=')?;
    let (name, value) = (name.trim(), percent_decode(value.trim(), false)?);
    let is_name = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    let is_value = value.bytes().all(|b| (b' '..=b'~').contains(&b));
    (is_name && is_value).then(|| (name.to_owned(), value.into_owned()))
}

impl SpanEnv {
    /// Reads it.
    ///
    /// # Errors
    /// When a variable is not what it has to be.
    pub fn from(text: &dyn Fn(&str) -> Result<Option<String>>) -> Result<Self> {
        let given = text(HEADERS)?.unwrap_or_default();
        let headers: Option<Vec<_>> = given.split(',').filter(|one| !one.trim().is_empty()).map(header).collect();
        // What it says is not repeated, for it is mostly a key.
        let headers = headers.ok_or_else(|| invalid(format!("{HEADERS} has to be a list such as api-key=abc,tenant=shop")))?;
        let to = text(ENDPOINT)?;
        if let Some(to) = &to {
            is_span_collector(ENDPOINT, to, !headers.is_empty())?;
        }
        Ok(Self { to, headers, service: text("OTEL_SERVICE_NAME")? })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(endpoint: &str, headers: &str) -> Result<SpanEnv> {
        let all = [(ENDPOINT, endpoint), (HEADERS, headers)];
        let given =
            |name: &str| all.iter().find(|(of, value)| *of == name && !value.is_empty()).map(|(_, value)| (*value).to_owned());
        SpanEnv::from(&|name| Ok(given(name)))
    }

    #[test]
    fn a_key_goes_only_where_nobody_reads_it_on_the_way() -> Result<()> {
        let env = read("https://otlp.example", " api-key = a%20b%3D , tenant=shop,")?;
        assert_eq!(env.headers, [("api-key".into(), "a b=".into()), ("tenant".into(), "shop".into())]);
        assert!(!format!("{env:?}").contains("a b="));
        assert!(read("http://otlp.example:4318", "").is_ok() && read("http://127.0.0.1:4318", "api-key=abc").is_ok());
        let refused = [
            ("http://otlp.example:4318", "api-key=abc"),
            ("otlp.example:4318", ""),
            ("https://otlp.example/?a=b", ""),
            ("http://169.254.169.254", ""),
            ("https://otlp.example", "s3cr3t"),
            ("https://otlp.example", "api-key=s3cr3t%0d%0aHost: b"),
        ];
        for (endpoint, headers) in refused {
            let why = read(endpoint, headers).err().map(|e| e.message).unwrap_or_default();
            assert!(why.contains("OTEL_EXPORTER_OTLP_") && !why.contains("s3cr3t"), "{endpoint} {headers}: {why}");
        }
        Ok(())
    }
}
