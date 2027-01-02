// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Files on their way to a backend.

use std::net::SocketAddr;

use beerus::Result;
use kinetio::net::TcpListener;

use super::tests::{Around, ask, with, with_all};

fn form(name: &str, content: &str) -> String {
    format!("--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"{name}\"\r\n\r\n{content}\r\n--b--\r\n")
}

async fn send(to: SocketAddr, body: &str) -> Result<(String, String)> {
    let (head, text) = ask(to, "POST /r/a\nContent-Type: multipart/form-data; boundary=b", body).await?;
    Ok((head.get(9..12).unwrap_or_default().to_owned(), String::from_utf8_lossy(&text).trim_end().to_owned()))
}

/// A scanner that knows one virus, and has no time for some files.
async fn scanner(listener: TcpListener) {
    while let Ok((stream, _)) = listener.accept().await {
        kinetio::spawn(async move {
            let mut all = Vec::new();
            while !all.ends_with(&[0; 4]) {
                let (read, mut piece) = stream.read(Vec::with_capacity(4096)).await;
                piece.truncate(read.unwrap_or_default());
                if piece.is_empty() {
                    return;
                }
                all.append(&mut piece);
            }
            let text = String::from_utf8_lossy(&all);
            let answer = if text.contains("virus") {
                "stream: Some.Virus FOUND\n"
            } else if text.contains("locked") {
                "INSTREAM size limit exceeded. ERROR\n"
            } else {
                "stream: OK\n"
            };
            drop(stream.write_all(answer.as_bytes().to_vec()).await);
        });
    }
}

#[test]
fn files_reach_the_backend_as_they_came_or_not_at_all() -> Result<()> {
    let how = [("max_file_size", "200000"), ("blocked_mime_types", "application/x-msdownload")];
    with_all(
        |_| Ok(()),
        &[("up", "file_security", &how)],
        async |to, Around { origin, .. }| {
            let large = form("a.txt", &"some text ".repeat(15_000));
            for good in [form("a.txt", "some text"), large] {
                assert_eq!(send(to, &good).await?.0, "200");
                let asked = origin.asked.borrow().last().cloned().unwrap_or_default();
                assert!(asked.strip_prefix("POST /r/a ") == Some(good.as_str()), "{} of {} bytes", asked.len(), good.len());
            }
            let before = origin.asked.borrow().len();
            for (bad, status, why) in [
                (form("a.exe", "MZ\0\0"), "403", "File type not allowed"),
                (form("a.txt", &"some text ".repeat(21_000)), "413", "File too large"),
                (form("a.php", "<?php system($_GET[1]);"), "403", "Malicious content detected: php_webshell"),
                ("--c--".to_owned(), "400", "Malformed multipart body"),
            ] {
                assert_eq!(send(to, &bad).await?, (status.to_owned(), why.to_owned()));
            }
            assert_eq!(origin.asked.borrow().len(), before);
            assert_eq!(ask(to, "POST /r/a", "<?php system($_GET[1]);").await?.0.get(9..12), Some("200"), "it is no form");
            Ok(())
        },
    )
}

#[test]
fn a_scanner_is_asked_and_has_to_answer() -> Result<()> {
    let nobody = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let at = format!("tcp://{nobody}");
    let strict = [("enable_clamav", "true"), ("clamav_addr", at.as_str())];
    with(&[("up", "file_security", &strict)], async |to, _| {
        assert_eq!(send(to, &form("a", "text")).await?.0, "503", "nobody has looked at it");
        let served = kinetio::spawn(scanner(TcpListener::bind(nobody)?));
        assert_eq!(send(to, &form("a", "text")).await?.0, "200");
        assert_eq!(send(to, &form("a", "a virus")).await?, ("403".into(), "Malware detected: Some.Virus".into()));
        assert_eq!(send(to, &form("a", "locked")).await?.0, "503");
        served.abort();
        Ok(())
    })?;
    let open = [&strict[..], &[("fail_open", "true")]].concat();
    with(&[("up", "file_security", &open)], async |to, _| {
        assert_eq!(send(to, &form("a", "text")).await?.0, "200");
        assert_eq!(send(to, &form("a", "<?php system($_GET[1]);")).await?.0, "403", "that is no matter of the scanner");
        Ok(())
    })
}

#[test]
fn one_upload_has_no_more_memory_than_there_is() -> Result<()> {
    with_all(
        |_| Ok(()),
        &[("up", "file_security", &[])],
        async |to, Around { control, .. }| {
            let large = form("a.txt", &"some text ".repeat(15_000));
            let mut others = control.share();
            assert!(others.grow(control.room_for_uploads().total, u64::MAX));
            assert_eq!(send(to, &large).await?.0, "503");
            assert_eq!(send(to, &form("a.txt", "some text")).await?.0, "200", "a small one is let in");
            drop(others);
            assert_eq!(send(to, &large).await?.0, "200");
            assert!(control.share().grow(control.room_for_uploads().total, control.room_for_uploads().total), "it is given back");
            Ok(())
        },
    )
}
