// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The dashboard, out of this binary.

use kinetio_http::{Request, Response, StatusCode};

/// A file of the dashboard, and what the build compressed it to.
#[derive(Debug)]
pub struct File {
    name: &'static str,
    /// Names its contents, quoted as `ETag` wants it.
    tag: &'static str,
    plain: &'static [u8],
    br: Option<&'static [u8]>,
    gzip: Option<&'static [u8]>,
}

/// Every file, by name.
static FILES: &[File] = include!(concat!(env!("OUT_DIR"), "/dashboard.rs"));

const PAGE: &str = "index.html";
/// Stands in the page for the one-time value its scripts carry.
const NONCE: &str = "NONCE_PLACEHOLDER";

fn find<'a>(files: &'a [File], name: &str) -> Option<&'a File> {
    files.binary_search_by(|f| f.name.cmp(name)).ok().and_then(|at| files.get(at))
}

fn extension(name: &str) -> &str {
    let last = name.rsplit('/').next().unwrap_or_default();
    last.rsplit_once('.').map_or("", |(_, extension)| extension)
}

fn media_type(name: &str) -> &'static str {
    match extension(name) {
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "html" => "text/html; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

/// Whether a path names a file, and no page of the dashboard, which finds
/// its own way from any path.
fn is_file(name: &str) -> bool {
    name.starts_with("assets/") || name.starts_with("static/") || media_type(name) != "application/octet-stream"
}

/// Whether `Accept-Encoding` lets an answer be `coding`.
fn accepts(header: &str, coding: &str) -> bool {
    let weight = |wanted: &str| {
        header.split(',').find_map(|part| {
            let mut pieces = part.split(';').map(str::trim);
            pieces.next().filter(|name| name.eq_ignore_ascii_case(wanted))?;
            let q = pieces.find_map(|p| p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")));
            Some(q.is_none_or(|q| q.trim().parse::<f32>().is_ok_and(|q| q > 0.0)))
        })
    };
    weight(coding).or_else(|| weight("*")).unwrap_or(false)
}

/// Answers a request with a file, or else with the page, whose scripts carry
/// `nonce`.
pub fn answer(req: &Request<'_>, nonce: &str) -> Response {
    find_answer(FILES, req.path(), &|name| req.header(name), nonce)
}

/// A request's header of a name.
type Headers<'a> = &'a dyn Fn(&str) -> Option<&'a str>;

fn find_answer(files: &[File], path: &str, header: Headers<'_>, nonce: &str) -> Response {
    let name = path.trim_start_matches('/');
    let found = find(files, name).filter(|f| f.name != PAGE);
    if let Some(file) = found {
        return serve(file, header);
    }
    if name != PAGE && is_file(name) {
        // The type is the one that was asked for, or a browser would report
        // a wrong type where a file is missing.
        return Response::text("Asset not found\n").status(StatusCode::NOT_FOUND).header("content-type", media_type(name));
    }
    let Some(page) = find(files, PAGE) else {
        return Response::text("This gateon was built without its dashboard. The API is at /v1.\n")
            .status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let page = String::from_utf8_lossy(page.plain).replace(NONCE, nonce);
    Response::new(StatusCode::OK)
        .header("content-type", media_type(PAGE))
        .header("cache-control", "no-cache, no-store, must-revalidate")
        .body(page)
}

fn serve(file: &File, header: Headers<'_>) -> Response {
    // The name of an asset says what is in it; the rest may be another after
    // an upgrade.
    let caching = if file.name.starts_with("assets/") { "public, max-age=31536000, immutable" } else { "no-cache" };
    let common = |status| Response::new(status).header("cache-control", caching).header("etag", file.tag);
    let is_known = |h: &str| h.split(',').any(|tag| tag.trim().trim_start_matches("W/") == file.tag);
    let varies = file.br.is_some() || file.gzip.is_some();
    let response = if header("if-none-match").is_some_and(is_known) {
        common(StatusCode::NOT_MODIFIED)
    } else {
        let accepted = header("accept-encoding").unwrap_or_default();
        let compressed = [("br", file.br), ("gzip", file.gzip)];
        let compressed =
            compressed.into_iter().find_map(|(coding, body)| Some((coding, body.filter(|_| accepts(accepted, coding))?)));
        let response = common(StatusCode::OK).header("content-type", media_type(file.name));
        match compressed {
            Some((coding, body)) => response.header("content-encoding", coding).body(body),
            None => response.body(file.plain),
        }
    };
    if varies { response.header("vary", "accept-encoding") } else { response }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIST: &[File] = &[
        File { name: "assets/app-1.js", tag: "\"1\"", plain: b"plain", br: Some(b"br"), gzip: Some(b"gz") },
        File { name: "index.html", tag: "\"2\"", plain: b"<script nonce=\"NONCE_PLACEHOLDER\">", br: None, gzip: None },
        File { name: "sw.js", tag: "\"3\"", plain: b"worker", br: None, gzip: None },
    ];

    fn get(files: &[File], path: &str, headers: &[(&str, &str)]) -> (u16, String, Response) {
        let header = |name: &str| headers.iter().find(|(n, _)| *n == name).map(|(_, value)| *value);
        let response = find_answer(files, path, &header, "once");
        let body = String::from_utf8_lossy(response.body_ref().as_bytes()).into_owned();
        (response.status_code().as_u16(), body, response)
    }

    fn header<'a>(response: &'a Response, name: &str) -> &'a str {
        response.headers().get(name).unwrap_or_default()
    }

    #[test]
    fn every_page_is_the_page_and_every_missing_file_is_missing() {
        for path in ["/", "/index.html", "/routes", "/routes/a.b"] {
            let (status, body, response) = get(DIST, path, &[]);
            assert_eq!((status, body.as_str()), (200, "<script nonce=\"once\">"), "{path}");
            assert!(header(&response, "cache-control").contains("no-store"), "{path}");
        }
        for path in ["/assets/app-2.js", "/assets/x", "/logo.png", "/assets/../index.html"] {
            assert_eq!(get(DIST, path, &[]).0, 404, "{path}");
        }
        assert_eq!(get(&[], "/", &[]).0, 503);
    }

    #[test]
    fn a_file_comes_in_the_coding_its_client_can_read() {
        for (accepted, body, coding) in [
            ("gzip, br", "br", "br"),
            ("gzip", "gz", "gzip"),
            ("br;q=0, gzip;q=0.5", "gz", "gzip"),
            ("gzip;q=0", "plain", ""),
            ("*;q=0", "plain", ""),
            ("*", "br", "br"),
            ("", "plain", ""),
        ] {
            let (status, answered, response) = get(DIST, "/assets/app-1.js", &[("accept-encoding", accepted)]);
            assert_eq!((status, answered.as_str(), header(&response, "content-encoding")), (200, body, coding), "{accepted}");
            assert_eq!(header(&response, "vary"), "accept-encoding", "{accepted}");
        }
    }

    #[test]
    fn what_a_browser_keeps_is_still_true_after_an_upgrade() {
        let (_, _, asset) = get(DIST, "/assets/app-1.js", &[]);
        assert!(header(&asset, "cache-control").contains("immutable"));
        let (_, _, worker) = get(DIST, "/sw.js", &[]);
        assert_eq!(header(&worker, "cache-control"), "no-cache");
        assert_eq!(get(DIST, "/sw.js", &[("if-none-match", "W/\"3\"")]).0, 304);
        assert_eq!(get(DIST, "/sw.js", &[("if-none-match", "\"1\"")]).0, 200);
    }
}
