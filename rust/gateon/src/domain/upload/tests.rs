// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

use beerus::Result;

use super::kind::tests::windows;
use super::*;
use crate::domain::policy::{Policy, Work};
use crate::usecase::object_tests::middleware;

const KIND: &str = "multipart/form-data; boundary=b";

fn how(config: &[(&str, &str)]) -> Result<Uploads> {
    match Policy::read(&middleware("up", "file_security", config))?.work {
        Work::Uploads(how) => Ok(how),
        other => Err(super::super::fail::invalid(format!("{other:?}"))),
    }
}

fn form(name: &str, kind: &str, content: &[u8]) -> Vec<u8> {
    let head = format!("--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"{name}\"\r\nContent-Type: {kind}\r\n\r\n");
    [head.as_bytes(), content, b"\r\n--b--\r\n"].concat()
}

fn said(config: &[(&str, &str)], name: &str, kind: &str, content: &[u8]) -> Result<String> {
    let all = Signatures::read(None)?;
    Ok(match files(&how(config)?, Some(&all), KIND, &form(name, kind, content)) {
        Ok(files) => format!("{}", files.len()),
        Err(Refusal::Policy(why) | Refusal::Malformed(why)) => why.to_owned(),
        Err(Refusal::TooLarge) => "large".into(),
        Err(Refusal::Malware(names)) => names,
    })
}

#[test]
fn a_list_means_what_a_file_is() -> Result<()> {
    const NOT: &str = "File type not allowed";
    let never = [("blocked_mime_types", "application/x-msdownload, text/html, application/x-sh")];
    let only = [("allowed_mime_types", "image/png, text/csv, application/xml")];
    let plain = [("allowed_mime_types", "text/plain")];
    let png: &[u8] = b"\x89PNG\r\n\x1a\n\0\0";
    for (config, name, kind, content, answer) in [
        (&never[..], "a.exe", "application/octet-stream", &b"MZ\0\0"[..], NOT),
        (&never, "a.txt", "text/plain", b"MZ\0\0", NOT),
        (&never, "a.exe", "text/plain", b"some text", NOT),
        (&never, "a.txt", "text/plain", b"<!doctype html>", NOT),
        (&never, "a.html", "text/plain", b"<p>a", NOT),
        (&never, "a", "text/html", b"<p>a", NOT),
        (&never, "a.txt", "text/plain", b"some text", "1"),
        (&only, "a.png", "image/png", png, "1"),
        (&only, "a.csv", "text/plain", b"a,b", "1"),
        (&only, "a.xml", "", b"<?xml version=\"1.0\"?><a/>", "1"),
        (&only, "a", "text/csv", b"a,b", "1"),
        (&only, "a.png", "image/png", b"a,b", NOT),
        (&only, "a.txt", "image/png", b"some text", NOT),
        (&only, "a.html", "text/csv", b"a,b", NOT),
        (&only, "a.pdf", "image/png", b"%PDF-1.4", NOT),
        (&plain, "a.csv", "text/csv", b"a,b", "1"),
        (&plain, "a.js", "text/plain", b"alert(1)", NOT),
        (&plain, "a.svg", "text/plain", b"<svg>", NOT),
    ] {
        assert_eq!(said(config, name, kind, content)?, answer, "{name} {kind} {config:?}");
    }
    Ok(())
}

#[test]
fn a_file_is_not_what_it_says() -> Result<()> {
    assert_eq!(said(&[], "a.jpg", "image/jpeg", b"#!/bin/sh\nls")?, "File extension mismatch");
    assert_eq!(said(&[], "a.pdf", "application/pdf", b"<script>")?, "File extension mismatch");
    let hidden = [b"\xff\xd8\xff\xe0\0", &windows()[..]].concat();
    assert_eq!(said(&[], "a.jpg", "image/jpeg", &hidden)?, "Embedded executable content detected");
    let bomb = said(&[], "a.txt", "text/plain", b"<?php eval($_GET[1]);")?;
    assert_eq!(bomb, "Malicious content detected: php_webshell");
    assert_eq!(said(&[("enable_signature_scan", "false")], "a.txt", "text/plain", b"<?php eval($_GET[1]);")?, "1");
    assert_eq!(said(&[("max_file_size", "3")], "a", "", b"abcd")?, "large");
    assert_eq!(said(&[("allowed_mime_types", "image/png")], "", "application/octet-stream", b"")?, "1", "nobody chose a file");
    Ok(())
}

#[test]
fn what_others_may_read_otherwise_is_refused() -> Result<()> {
    let judge =
        |body: &str| files(&how(&[])?, None, KIND, body.as_bytes()).map_err(|e| super::super::fail::invalid(format!("{e:?}")));
    let coded = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"\r\nContent-Transfer-Encoding: base64\r\n\r\nTVo=\r\n--b--\r\n";
    for bad in [coded, "", "--c\r\n", "--b\r\nContent-Disposition: form-data; filename=a b; x\r\n\r\na\r\n--b--\r\n"] {
        assert!(judge(bad).is_err(), "{bad:?}");
    }
    let body = form("a", "", b"here");
    let at = files(&how(&[])?, None, KIND, &body).unwrap_or_default();
    assert_eq!(at.first().and_then(|at| body.get(at.clone())), Some(&b"here"[..]));
    Ok(())
}
