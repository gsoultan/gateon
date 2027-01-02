// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The operator's modules on the way of a request.

use beerus::Result;
use gateon_proto::v1;

use super::tests::{Around, ask, with_all};
use crate::domain::plugin::tests::module;

/// It sets a header for who knows the word, works long for who asks for
/// `/r/long`, and never ends for who asks for `/r/never`.
const GUEST: &str = r#"
  (data (i32.const 32) "authorization")
  (func (export "handle") (local $i i32)
    (drop (call $url (i32.const 100) (i32.const 50)))
    (if (i32.eq (i32.load8_u (i32.const 103)) (i32.const 110)) (then (loop (br 0))))
    (if (i32.eq (i32.load8_u (i32.const 103)) (i32.const 108)) (then
      (loop
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if 0 (i32.lt_u (local.get $i) (i32.const 300000))))))
    (if (call $get (i32.const 32) (i32.const 13) (i32.const 200) (i32.const 50))
      (then (call $set (i32.const 0) (i32.const 6) (i32.const 16) (i32.const 3)))))"#;

#[test]
fn a_module_changes_what_the_backend_gets() -> Result<()> {
    let wasm_blob = module(GUEST)?;
    let set = |control: &crate::usecase::Control| {
        let plugin = v1::Middleware { id: "w".into(), r#type: "wasm".into(), wasm_blob, ..v1::Middleware::default() };
        control.save_object(plugin, true).map(drop)
    };
    with_all(set, &[("log", "accesslog", &[])], async |to, Around { origin, control, .. }| {
        let mut route = crate::usecase::object_tests::route("r", "app", &["w", "log"]);
        route.id = "r".into();
        control.save_object(route, true)?;
        let last = || origin.shown.borrow().clone();
        for path in ["/r/a", "/r/long"] {
            let (head, _) = ask(to, &format!("GET {path}\nAuthorization: word\nX_Wasm: mine\nX-Wasm: mine"), "").await?;
            assert!(head.starts_with("http/1.1 200"), "{head}");
            assert!(last().contains("x-wasm: ran") && !last().contains("mine"), "{}", last());
        }
        ask(to, "GET /r/a", "").await?;
        assert!(!last().contains("x-wasm"), "{}", last());
        let before = origin.asked.borrow().len();
        let (head, _) = ask(to, "GET /r/never\nAuthorization: word", "").await?;
        assert!(head.starts_with("http/1.1 503") && origin.asked.borrow().len() == before, "{head}");
        Ok(())
    })
}
