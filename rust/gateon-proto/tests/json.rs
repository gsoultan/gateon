// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The REST JSON is held to what the Go gateway wrote for the same messages:
//! `testdata/*.bin` is a message and `*.json` the Go gateway's JSON of it.

use gateon_proto::{json, v1};
use kinetio_http::protobuf::Message;
use serde_json::Value;

type Outcome = Result<(), Box<dyn std::error::Error>>;

fn holds<M: Message>(binary: &[u8], expected: &str) -> Outcome {
    let message = M::decode(binary)?;
    let written = String::from_utf8(json::encode(&message)?)?;
    let (ours, theirs): (Value, Value) = (serde_json::from_str(&written)?, serde_json::from_str(expected)?);
    assert_eq!(ours, theirs, "{}", M::TYPE_NAME);
    // And it reads back as the same message.
    assert_eq!(M::decode_json(written.as_bytes())?.encode_to_vec(), message.encode_to_vec(), "{}", M::TYPE_NAME);
    Ok(())
}

macro_rules! fixtures {
    ($($test:ident $file:literal $message:ident)*) => {$(
        #[test]
        fn $test() -> Outcome {
            holds::<v1::$message>(
                include_bytes!(concat!("../testdata/", $file, ".bin")),
                include_str!(concat!("../testdata/", $file, ".json")),
            )
        }
    )*};
}

fixtures! {
    lists_and_escapes "users" ListUsersResponse
    nested_defaults "settings" GlobalConfig
    an_empty_message "global-empty" GlobalConfig
    a_map "middleware" Middleware
    a_list_of_messages "service" Service
    an_enum_is_its_number "entrypoint" EntryPoint
    numbers_with_fractions "governor" ResourceGovernorStats
}

#[test]
fn an_optional_field_that_is_not_set_is_left_out() -> Outcome {
    holds::<v1::WafCategories>(include_bytes!("../testdata/optional.bin"), include_str!("../testdata/optional.json"))
}

#[test]
fn a_brief_list_has_only_what_is_set() -> Outcome {
    let service = v1::Service {
        id: "a".into(),
        health_check_port: 0,
        weighted_targets: vec![v1::Target { url: "http://a:1".into(), ..v1::Target::default() }],
        ..v1::Service::default()
    };
    let written = String::from_utf8(json::encode_items(&[service.clone(), v1::Service::default()])?)?;
    assert_eq!(written, r#"[{"id":"a","weighted_targets":[{"url":"http://a:1"}]},{}]"#);
    assert_eq!(json::decode_list::<v1::Service>(written.as_bytes())?, [service, v1::Service::default()]);
    Ok(())
}
