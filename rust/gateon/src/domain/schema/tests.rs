// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

use beerus::{Error, Result};
use kinetio_http::json::from_slice;

use super::*;

fn said(schema: &Schema, body: &str) -> Result<String> {
    let value = from_slice(body.as_bytes()).map_err(Error::internal)?;
    Ok(schema.check(&value, body.len()).map_or_else(|e| format!("{} {}", e.keyword, e.place()), |()| String::new()))
}

/// A schema, what it takes, and what it does not.
type Case = (&'static str, &'static [&'static str], &'static [&'static str]);

const CASES: [Case; 40] = [
    ("true", &["1", "{}"], &[]),
    ("false", &[], &["1", "null"]),
    (r#"{"type":"integer"}"#, &["1", "1.0", "-3", "1e3"], &["1.5", "\"1\"", "true", "null"]),
    (r#"{"type":["string","null"]}"#, &["\"a\"", "null"], &["0", "[]"]),
    (r#"{"const":1}"#, &["1", "1.0"], &["true", "\"1\"", "2"]),
    (r#"{"const":{"a":[1,2],"b":null}}"#, &[r#"{"b":null,"a":[1.0,2]}"#], &[r#"{"a":[2,1],"b":null}"#, r#"{"a":[1,2]}"#]),
    (r#"{"enum":["a",1,false]}"#, &["\"a\"", "1", "false"], &["0", "\"b\"", "null"]),
    (r#"{"minimum":1,"maximum":3}"#, &["1", "3", "\"9\""], &["0.99", "3.01"]),
    (r#"{"exclusiveMinimum":1,"exclusiveMaximum":3}"#, &["2", "1.01"], &["1", "3"]),
    (r#"{"minimum":1,"exclusiveMinimum":true}"#, &["2"], &["1"]),
    (r#"{"maximum":9007199254740993}"#, &["9007199254740993"], &["9007199254740994"]),
    (r#"{"multipleOf":0.01}"#, &["0.07", "19.99", "4"], &["0.075"]),
    (r#"{"multipleOf":3}"#, &["9", "0", "-6"], &["10", "9.5"]),
    (r#"{"minLength":2,"maxLength":3}"#, &["\"ab\"", "\"\u{1f600}\u{1f600}\"", "1"], &["\"a\"", "\"abcd\"", "\"\u{1f600}\""]),
    (r#"{"pattern":"^a\\d$"}"#, &["\"a1\"", "1"], &["\"ab\""]),
    (r#"{"items":{"type":"string"}}"#, &["[]", "[\"a\"]", "{}"], &["[\"a\",1]"]),
    (r#"{"prefixItems":[{"type":"string"}],"items":false}"#, &["[\"a\"]", "[]"], &["[1]", "[\"a\",1]"]),
    (r#"{"items":[{"type":"string"}],"additionalItems":{"type":"null"}}"#, &["[\"a\",null]"], &["[1]", "[\"a\",1]"]),
    (r#"{"additionalItems":false}"#, &["[1,2]"], &[]),
    (r#"{"minItems":1,"maxItems":2}"#, &["[1]"], &["[]", "[1,2,3]"]),
    (r#"{"uniqueItems":true}"#, &["[1,2,\"1\",true]", "[[1,2],[12]]"], &["[1,1.0]", r#"[{"a":1,"b":2},{"b":2,"a":1}]"#]),
    (r#"{"contains":{"type":"null"}}"#, &["[1,null]"], &["[]", "[1]"]),
    (r#"{"contains":{"type":"null"},"minContains":0,"maxContains":1}"#, &["[]", "[null]"], &["[null,null]"]),
    (r#"{"required":["a"]}"#, &[r#"{"a":null}"#, "[]"], &["{}"]),
    (
        r#"{"properties":{"a":{"type":"string"}},"additionalProperties":false}"#,
        &[r#"{"a":""}"#, "{}"],
        &[r#"{"a":1}"#, r#"{"b":1}"#],
    ),
    (
        r#"{"patternProperties":{"^x-":{"type":"string"}},"additionalProperties":{"type":"null"}}"#,
        &[r#"{"x-a":"","b":null}"#],
        &[r#"{"x-a":1}"#, r#"{"b":1}"#],
    ),
    (r#"{"propertyNames":{"maxLength":2}}"#, &[r#"{"ab":1}"#], &[r#"{"abc":1}"#]),
    (r#"{"minProperties":1,"maxProperties":1}"#, &[r#"{"a":1}"#], &["{}", r#"{"a":1,"b":1}"#]),
    (r#"{"dependentRequired":{"a":["b"]}}"#, &["{}", r#"{"a":1,"b":1}"#], &[r#"{"a":1}"#]),
    (r#"{"dependencies":{"a":["b"],"c":{"required":["d"]}}}"#, &[r#"{"c":1,"d":1}"#], &[r#"{"a":1}"#, r#"{"c":1}"#]),
    (r#"{"allOf":[{"minimum":1},{"maximum":2}]}"#, &["1"], &["0", "3"]),
    (r#"{"anyOf":[{"type":"string"},{"minimum":5}]}"#, &["\"a\"", "5"], &["4"]),
    (r#"{"oneOf":[{"multipleOf":2},{"multipleOf":3}]}"#, &["2", "3"], &["6", "1"]),
    (r#"{"not":{"type":"string"}}"#, &["1"], &["\"a\""]),
    (
        r#"{"if":{"required":["a"]},"then":{"required":["b"]},"else":{"required":["c"]}}"#,
        &[r#"{"a":1,"b":1}"#, r#"{"c":1}"#],
        &[r#"{"a":1}"#, "{}"],
    ),
    (
        r##"{"$defs":{"node":{"type":"object","properties":{"next":{"$ref":"#/$defs/node"}},"additionalProperties":false}},"$ref":"#/$defs/node"}"##,
        &["{}", r#"{"next":{"next":{}}}"#],
        &[r#"{"next":{"other":1}}"#],
    ),
    (
        r##"{"$id":"https://a/b.json","$defs":{"x":{"$anchor":"x","type":"null"},"y/z":{"$id":"c.json","type":"string"}},"properties":{"p":{"$ref":"#x"},"q":{"$ref":"c.json"},"r":{"$ref":"https://a/b.json#/$defs/y~1z"}}}"##,
        &[r#"{"p":null,"q":"","r":""}"#],
        &[r#"{"p":1}"#, r#"{"q":1}"#, r#"{"r":1}"#],
    ),
    (
        r#"{"allOf":[{"properties":{"a":{}}}],"anyOf":[{"properties":{"b":{"type":"null"}},"required":["b"]},true],"unevaluatedProperties":false}"#,
        &[r#"{"a":1}"#, r#"{"a":1,"b":null}"#],
        &[r#"{"c":1}"#, r#"{"b":1}"#],
    ),
    (r#"{"prefixItems":[true],"contains":{"type":"null"},"unevaluatedItems":false}"#, &["[1,null]"], &["[1,null,2]"]),
    (r#"{"format":"email","title":"x","default":1}"#, &["\"what\""], &[]),
];

#[test]
fn a_value_is_as_the_schema_says() -> Result<()> {
    for (text, good, bad) in CASES {
        let schema = read(text)?;
        for body in good {
            assert_eq!(said(&schema, body)?, "", "{text}: {body}");
        }
        for body in bad {
            assert_ne!(said(&schema, body)?, "", "{text}: {body}");
        }
    }
    Ok(())
}

#[test]
fn a_fault_says_where_it_is() -> Result<()> {
    let text = r#"{"properties":{"a/b":{"items":{"properties":{"c":{"type":"string"}},"unevaluatedProperties":false}}}}"#;
    let schema = read(text)?;
    assert_eq!(said(&schema, r#"{"a/b":[{},{"c":1}]}"#)?, "type /a~1b/1/c");
    assert_eq!(said(&schema, r#"{"a/b":[{},{"d":1}]}"#)?, "unevaluatedProperties /a~1b/1/d");
    Ok(())
}

#[test]
fn what_cannot_be_used_is_refused_at_once() {
    for (text, why) in [
        ("1", "no schema"),
        ("{", "no JSON"),
        (r#"{"type":"text"}"#, "no type"),
        (r#"{"properties":{"a":1}}"#, "/properties/a is no schema"),
        (r#"{"$ref":"https://elsewhere/s.json"}"#, "not in this schema"),
        (r##"{"$ref":"#/$defs/a"}"##, "not in this schema"),
        (r#"{"pattern":"(?!a)"}"#, "looks ahead"),
        (r#"{"minLength":-1}"#, "whole number"),
        (r#"{"required":"a"}"#, "no list"),
        (r#"{"minimum":"1"}"#, "no number"),
    ] {
        assert!(read(text).is_err_and(|e| e.message.contains(why)), "{text}: {:?}", read(text).err());
    }
}

#[test]
fn a_schema_cannot_make_work_without_end() -> Result<()> {
    assert!(said(&read(r##"{"$ref":"#"}"##)?, "1")?.starts_with("$ref"));
    // Each level doubles what there is to do.
    let text = r##"{"properties":{"a":{"allOf":[{"$ref":"#"},{"$ref":"#"}]}}}"##;
    let deep = format!("{}1{}", r#"{"a":"#.repeat(100), "}".repeat(100));
    assert!(said(&read(text)?, &deep)?.starts_with("$schema"));
    Ok(())
}
