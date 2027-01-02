// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What an API takes, as its OpenAPI document says.

use gwaf::schema::Schema;
use gwaf_openapi::{Options, parse};

/// The longest document.
const MOST: usize = 1 << 20;

/// Reads a document.
///
/// # Errors
/// Why it describes nothing that could be held against a request.
pub fn read(document: &str) -> Result<Schema, String> {
    if document.len() > MOST {
        return Err(format!("the document is longer than {} KiB", MOST >> 10));
    }
    let api = parse(document.as_bytes(), Options::default()).map_err(|e| e.to_string())?;
    if api.operations.is_empty() {
        return Err("the document describes no operations, so nothing would be checked".into());
    }
    api.schema().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_document_is_read_or_refused() {
        let of = |paths: &str| format!(r#"{{"openapi":"3.0.0","info":{{"title":"a","version":"1"}},"paths":{paths}}}"#);
        let one = of(r#"{"/a":{"get":{"responses":{"200":{"description":"a"}}}}}"#);
        assert!(read(&one).is_ok_and(|schema| schema.operations().len() == 1));
        for wrong in [of("{}"), "{".into(), r#"{"swagger":"2.0"}"#.into(), format!("{one}{}", " ".repeat(MOST))] {
            assert!(read(&wrong).is_err(), "{:.40}", wrong);
        }
    }
}
