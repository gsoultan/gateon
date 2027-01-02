// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which requests are in the access log, and what it says of them.

use beerus::Result;
use gateon_proto::v1;
use kinetio::net::TcpStream;
use kinetio::time::sleep;

use super::tests::{Set, ask, with_env};
use crate::config::Env;
use crate::domain::fail::invalid;
use crate::usecase::Control;
use crate::usecase::object_tests::entrypoint;

const AUTH: Set<'_> = ("in", "auth", &[("type", "basic"), ("users", "a:b")]);
const LOG: Set<'_> = ("log", "accesslog", &[]);
const GOOD: &str = "GET /r/a?token=secret\nAuthorization: Basic YTpi\nX-Forwarded-For: 203.0.113.7";

/// The lines of the access log that these requests and one whose client goes
/// leave, when the entrypoint is set like that.
fn written(one_in: Option<u32>, is_logged: bool, middlewares: &[Set<'_>], asks: &[&str], goes: bool) -> Result<Vec<String>> {
    let mut all = Vec::new();
    let env = |env: &mut Env| env.traffic.one_line_in = one_in;
    with_env(
        env,
        |_| Ok(()),
        middlewares,
        async |to, around| {
            let control = around.control;
            control.save_object(v1::EntryPoint { access_log_enabled: is_logged, ..entrypoint("web", &to.to_string()) }, true)?;
            let mut seen = control.log_begins();
            control.log_since(&mut seen);
            for head in asks {
                ask(to, head, "").await?;
            }
            let lines = |control: &Control, seen: &mut u64| {
                let lines = control.log_since(seen);
                lines.iter().filter(|line| line.contains("request_id=")).map(|line| line.to_string()).collect::<Vec<_>>()
            };
            if goes {
                let half =
                    "POST /r/half HTTP/1.1\r\nHost: a.example\r\nAuthorization: Basic YTpi\r\nContent-Length: 10\r\n\r\nhalf";
                let talk = TcpStream::connect(to).await?;
                talk.write_all(half.as_bytes().to_vec()).await.0?;
                sleep(std::time::Duration::from_millis(50)).await;
            }
            for _ in 0..50 {
                all.extend(lines(&control, &mut seen));
                if all.len() >= asks.len() + usize::from(goes) {
                    break;
                }
                sleep(std::time::Duration::from_millis(5)).await;
            }
            Ok(())
        },
    )?;
    Ok(all)
}

fn says(line: &str, parts: &[&str]) {
    for part in parts {
        assert!(line.contains(part), "{part} is not in {line}");
    }
}

#[test]
fn an_entrypoint_has_all_that_comes_to_it_written_down() -> Result<()> {
    let all = written(Some(1), true, &[AUTH], &[GOOD, "GET /r/b", "GET /nowhere"], true)?;
    let [good, refused, astray, gone] = &*all else { return Err(invalid(format!("{all:?}"))) };
    says(good, &["entrypoint=web", "route=r", "host=a.example", "method=GET", "path=/r/a ", "status=200"]);
    says(good, &["client=203.0.113.7", "remote_addr=127.0.0.1:", "bytes=", " ms="]);
    assert!(!good.contains("secret"), "{good}");
    says(refused, &["route=r", "path=/r/b", "status=401"]);
    says(astray, &["route=\"\"", "path=/nowhere", "status=404"]);
    says(gone, &["route=r", "path=/r/half", "status=499"]);
    Ok(())
}

#[test]
fn a_route_has_its_own_written_down_and_nobody_is_without_being_asked() -> Result<()> {
    let asks = ["GET /r/b", "GET /nowhere"];
    let all = written(Some(1), false, &[AUTH, LOG], &asks, false)?;
    assert_eq!(all.len(), 1, "{all:?}");
    says(&all.concat(), &["path=/r/b", "status=401"]);
    assert!(written(Some(1), false, &[AUTH], &asks, false)?.is_empty());
    Ok(())
}

#[test]
fn one_in_so_many_is_written_down() -> Result<()> {
    let asks = ["GET /r/1", "GET /r/2", "GET /r/3", "GET /r/4", "GET /r/5", "GET /r/6", "GET /r/7"];
    let all = written(Some(3), true, &[], &asks, false)?;
    assert_eq!(all.len(), 2, "{all:?}");
    says(&all.concat(), &["path=/r/3", "path=/r/6"]);
    assert!(written(None, true, &[], &asks, false)?.is_empty());
    Ok(())
}
