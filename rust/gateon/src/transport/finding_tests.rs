// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the dashboard gets of what was found, over a real connection.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use beerus::Result;

use super::tests::{ask, gated_with, move_in, set_up, to_its_end};
use crate::domain::threat::Outcome;
use crate::scratch;
use crate::usecase::threat_tests::{finding, see};

/// Somebody who watches `path` from now on.
fn watching(addr: SocketAddr, path: &str, caller: &str) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let request = format!("GET {path} HTTP/1.1\r\nhost: {addr}\r\nauthorization: {caller}\r\nconnection: close\r\n\r\n");
    stream.write_all(request.as_bytes())?;
    let mut head = [0; 2048];
    let read = stream.read(&mut head)?;
    assert!(head.get(..read).is_some_and(|head| head.starts_with(b"HTTP/1.1 200")));
    Ok(stream)
}

#[test]
fn what_was_found_is_listed_opened_and_watched() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let caller = set_up(&dir)?;
    gated_with(move_in(&dir), |addr, control| {
        let signed = [("authorization", caller.as_str())];
        see(control, finding("before", Outcome::Blocked), [11, 0, 0, 1], "r");
        control.tend_threats()?;
        let (mut list, mut all) =
            (watching(addr, "/v1/diag/security-threats/watch", &caller)?, watching(addr, "/v1/watch", &caller)?);
        see(control, finding("waf_blocked", Outcome::Blocked), [11, 0, 0, 2], "r");
        control.tend_threats()?;

        let (status, listed) = ask(addr, "GET /v1/diag/security-threats?search=waf_blocked", &signed, "")?;
        assert!(status == 200 && listed.contains(r#""source":"11.0.0.2""#) && !listed.contains("before"), "{listed}");
        let id = listed.split(r#""id":""#).nth(1).and_then(|rest| rest.split('"').next()).unwrap_or_default();
        let (status, one) = ask(addr, &format!("GET /v1/diag/security-threats/{id}"), &signed, "")?;
        assert!(status == 200 && one.contains(r#""threat":{"#) && one.contains(r#""type":"waf_blocked""#), "{one}");
        assert_eq!(ask(addr, "GET /v1/diag/security-threats/none", &signed, "")?.0, 404);
        assert_eq!(ask(addr, &format!("GET /v1/diag/security-threats/{id}"), &[], "")?.0, 401);

        assert_eq!(ask(addr, "POST /v1/logout", &[signed[0], ("content-type", "application/json")], "{}")?.0, 200);
        let (list, all) = (to_its_end(&mut list)?, to_its_end(&mut all)?);
        for told in [&list, &all] {
            assert!(told.contains(r#""sourceIp":"11.0.0.2""#) && told.contains(r#""type":"waf_blocked""#), "{told}");
            assert!(told.contains(&format!(r#""id":"{id}""#)) && !told.contains("hunter22"), "{told}");
        }
        assert!(!list.contains("11.0.0.1") && all.contains(r#"{"type":"threat","data":{"#), "{list}{all}");
        Ok(())
    })
}

#[test]
fn the_first_page_counts_what_was_found() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let caller = set_up(&dir)?;
    gated_with(move_in(&dir), |addr, control| {
        for client in [1, 1, 2] {
            see(control, finding("waf_blocked", Outcome::Blocked), [11, 0, 0, client], "r");
        }
        control.tend_threats()?;
        let (status, told) = ask(addr, "GET /v1/diag/metrics", &[("authorization", caller.as_str())], "")?;
        let security = told.split(r#""security":"#).nth(1).unwrap_or_default();
        assert!(status == 200 && security.contains("11.0.0.1") && security.contains("waf_blocked"), "{told}");
        assert!(security.contains(r#""value":3"#) && security.contains(r#""value":2"#), "{security}");
        Ok(())
    })
}
