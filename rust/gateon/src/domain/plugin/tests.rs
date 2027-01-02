// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

use std::sync::Arc;

use beerus::{Error, Result};

use super::{Finding, Plugin, Seen, Stopped, Wish, check};

/// What a module of these parts is, with the gateway's functions and a
/// memory.
pub(crate) fn module(parts: &str) -> Result<Vec<u8>> {
    let text = format!(
        r#"(module
          (import "env" "set_header" (func $set (param i32 i32 i32 i32)))
          (import "env" "get_header" (func $get (param i32 i32 i32 i32) (result i32)))
          (import "env" "get_url" (func $url (param i32 i32) (result i32)))
          (import "env" "get_method" (func $method (param i32 i32) (result i32)))
          (import "env" "log" (func $log (param i32 i32)))
          (import "env" "record_threat" (func $threat (param i32 i32 i32 i32 f64)))
          (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
          (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "random_get" (func $random (param i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "clock_time_get" (func $time (param i32 i64 i32) (result i32)))
          (import "wasi_snapshot_preview1" "environ_sizes_get" (func $environ (param i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "fd_prestat_get" (func $prestat (param i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "path_open"
            (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "X-Wasm") (data (i32.const 16) "ran")
          {parts})"#
    );
    wat::parse_str(text).map_err(Error::internal)
}

fn seen() -> Arc<Seen> {
    let headers = [("X-Name", "ann"), ("x-name", "bob")].map(|(name, value)| (name.to_owned(), value.to_owned()));
    Arc::new(Seen { method: "POST".into(), url: "/a?b=1".into(), headers: headers.into() })
}

fn run(parts: &str, steps: u64) -> Result<Result<Wish, Stopped>> {
    let blob = module(parts)?;
    check(&blob)?;
    Ok(Plugin::new(&blob)?.run(&seen(), steps))
}

fn header(wish: &Wish) -> Vec<(&str, &str)> {
    wish.headers.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect()
}

#[test]
fn a_module_sees_a_request_and_changes_it() -> Result<()> {
    // Each text goes where the last one ended, and all of it into a header.
    let parts = r#"(data (i32.const 32) "x-name")
      (func (export "handle") (local $at i32)
        (local.set $at (i32.const 100))
        (local.set $at (i32.add (local.get $at) (call $method (local.get $at) (i32.const 50))))
        (local.set $at (i32.add (local.get $at) (call $url (local.get $at) (i32.const 50))))
        (local.set $at (i32.add (local.get $at) (call $get (i32.const 32) (i32.const 6) (local.get $at) (i32.const 50))))
        (call $set (i32.const 0) (i32.const 6) (i32.const 16) (i32.const 3))
        (local.set $at (i32.add (local.get $at) (call $get (i32.const 0) (i32.const 6) (local.get $at) (i32.const 50))))
        (call $set (i32.const 0) (i32.const 6) (i32.const 100) (i32.sub (local.get $at) (i32.const 100)))
        (call $log (i32.const 16) (i32.const 3))
        (call $threat (i32.const 0) (i32.const 6) (i32.const 16) (i32.const 3) (f64.const 1e9))
        (call $threat (i32.const 0) (i32.const 6) (i32.const 16) (i32.const 3) (f64.const nan)))"#;
    let wish = run(parts, 100_000)?.unwrap_or_default();
    assert_eq!(header(&wish), [("X-Wasm", "POST/a?b=1annran")]);
    assert_eq!(wish.notes, ["ran"]);
    let found = |score| Finding { kind: "X-Wasm".into(), details: "ran".into(), score };
    assert_eq!(wish.findings, [found(100.0), found(0.0)]);
    Ok(())
}

#[test]
fn a_text_that_does_not_fit_is_not_written() -> Result<()> {
    // It learns the length and what was there is still there.
    let parts = r#"(func (export "handle")
        (if (i32.eq (call $url (i32.const 16) (i32.const 5)) (i32.const 6))
          (then (call $set (i32.const 0) (i32.const 6) (i32.const 16) (i32.const 3)))))"#;
    assert_eq!(header(&run(parts, 100_000)?.unwrap_or_default()), [("X-Wasm", "ran")]);
    Ok(())
}

#[test]
fn nothing_of_a_module_that_breaks_off_is_done() -> Result<()> {
    let set = "(call $set (i32.const 0) (i32.const 6) (i32.const 16) (i32.const 3))";
    let whole = "(call $random (i32.const 0) (i32.const 65536))";
    for (rest, why) in [
        ("(unreachable)", "unreachable"),
        ("(call $exit (i32.const 3))", "3"),
        ("(call $log (i32.const 65530) (i32.const 50))", "out of bounds"),
        ("(call $log (i32.const -1) (i32.const -1))", "too long"),
        ("(call $set (i32.const 40) (i32.const 4) (i32.const 16) (i32.const 3))", "the gateway itself decides about Host"),
        ("(call $set (i32.const 50) (i32.const 17) (i32.const 16) (i32.const 3))", "decides about Transfer-Encoding"),
        ("(call $set (i32.const 70) (i32.const 15) (i32.const 16) (i32.const 3))", "decides about X_Forwarded_For"),
        ("(call $set (i32.const 0) (i32.const 6) (i32.const 90) (i32.const 3))", "cannot be a header"),
        ("(loop (call $log (i32.const 16) (i32.const 3)) (br 0))", "too much"),
    ] {
        let parts = format!(
            r#"(data (i32.const 40) "Host") (data (i32.const 50) "Transfer-Encoding") (data (i32.const 70) "X_Forwarded_For")
               (data (i32.const 90) "a\0ab") (func (export "handle") {set} {rest})"#
        );
        match run(&parts, 1_000_000)? {
            Err(Stopped::Failed(is)) => assert!(is.contains(why), "{rest}: {is}"),
            other => assert!(why.is_empty(), "{rest}: {other:?}"),
        }
    }
    for endless in [
        "(loop (br 0))".to_owned(),
        format!("(loop (drop {whole}) (br 0))"),
        "(loop (drop (call $url (i32.const 0) (i32.const 0))) (br 0))".into(),
        "(memory.fill (i32.const 0) (i32.const 0) (i32.const 65536)) (loop (memory.fill (i32.const 0) (i32.const 0) (i32.const 65536)) (br 0))".into(),
    ] {
        assert_eq!(run(&format!(r#"(func (export "handle") {endless})"#), 1_000_000)?, Err(Stopped::Tired), "{endless}");
    }
    let deep = run(r#"(func $deep (call $deep) (nop)) (func (export "handle") (call $deep) (nop))"#, 10_000_000)?;
    assert!(matches!(deep, Err(Stopped::Failed(_))), "{deep:?}");
    Ok(())
}

#[test]
fn what_the_gateway_does_for_a_module_is_not_free() -> Result<()> {
    let plugin = Plugin::new(&module(
        r#"(func (export "handle") (local $i i32)
          (loop (drop (call $url (i32.const 1000) (i32.const 60000)))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if 0 (i32.lt_u (local.get $i) (i32.const 1000)))))"#,
    )?)?;
    let luck = r#"(func (export "handle") (local $i i32)
      (loop (drop (call $random (i32.const 1000) (i32.const 60000)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if 0 (i32.lt_u (local.get $i) (i32.const 50)))))"#;
    assert_eq!(run(luck, 1_000_000)?, Err(Stopped::Tired));
    assert_eq!(run(luck, 4_000_000)?, Ok(Wish::default()));
    let with = |length| Arc::new(Seen { url: "a".repeat(length), ..Seen::default() });
    assert_eq!(plugin.run(&with(1), 1_000_000), Ok(Wish::default()));
    assert_eq!(plugin.run(&with(8000), 1_000_000), Err(Stopped::Tired));
    Ok(())
}

#[test]
fn a_toolchain_finds_what_it_expects() -> Result<()> {
    let set = "(call $set (i32.const 0) (i32.const 6) (i32.const 16) (i32.const 3))";
    for (first, is_ready) in [
        ("(func (export \"_start\") (global.set $ready (i32.const 1)) (call $exit (i32.const 0)))", true),
        ("(func (export \"_initialize\") (global.set $ready (i32.const 1)))", true),
        ("(func $begin (global.set $ready (i32.const 1))) (start $begin)", true),
        ("", false),
    ] {
        let parts = format!(
            "(global $ready (mut i32) (i32.const 0)) {first}
             (func (export \"handle\") (result i64) (if (global.get $ready) (then {set})) (i64.const 7))"
        );
        assert_eq!(!run(&parts, 100_000)?.unwrap_or_default().headers.is_empty(), is_ready, "{first}");
    }
    // Something is written, there is a time, and there are no files.
    let parts = format!(
        r#"(data (i32.const 200) "\00\00\00\00\05\00\00\00\00\00\00\00\02\00\00\00")
           (func (export "handle") (if (i32.and
             (i32.and
               (i32.eqz (call $write (i32.const 1) (i32.const 200) (i32.const 2) (i32.const 300)))
               (i32.eq (i32.load (i32.const 300)) (i32.const 7)))
             (i32.and
               (i32.and
                 (i32.eqz (call $time (i32.const 0) (i64.const 0) (i32.const 304)))
                 (i64.gt_u (i64.load (i32.const 304)) (i64.const 1700000000000000000)))
               (i32.and
                 (i32.and (i32.eqz (call $environ (i32.const 300) (i32.const 304))) (i32.eqz (i32.load (i32.const 300))))
                 (i32.and
                   (i32.eq (call $prestat (i32.const 3) (i32.const 300)) (i32.const 8))
                   (i32.eq (call $open (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)
                     (i64.const 0) (i64.const 0) (i32.const 0) (i32.const 300)) (i32.const 52))))))
             (then {set})))"#
    );
    assert_eq!(header(&run(&parts, 100_000)?.unwrap_or_default()), [("X-Wasm", "ran")]);
    Ok(())
}

#[test]
fn what_cannot_run_is_not_taken() -> Result<()> {
    for (text, why) in [
        (r#"(module (import "env" "launch" (func)))"#, "launch"),
        (r#"(module (import "env" "log" (func (param i64))))"#, "log"),
        ("(module (memory 300))", "memory"),
        (r#"(module (func unreachable) (start 0))"#, ""),
    ] {
        let blob = wat::parse_str(text).map_err(Error::internal)?;
        let is = check(&blob).err().map(|e| e.message.to_string()).unwrap_or_default();
        assert!(is.contains(why) && is.is_empty() == why.is_empty(), "{text}: {is}");
    }
    assert!(check(b"\0asm\x01\0\0\0\x01").is_err() && check(b"hello").is_err() && check(b"").is_err());
    // What a module may still have is had.
    assert_eq!(run(r#"(func (export "handle") (drop (memory.grow (i32.const 200))))"#, 1_000_000)?, Ok(Wish::default()));
    Ok(())
}
