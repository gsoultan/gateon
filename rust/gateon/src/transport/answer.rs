// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How a refusal is written for each protocol.

use std::fmt::Write;
use std::sync::LazyLock;
use std::time::Duration;

use beerus::{Code, Ctx, Error, Logger, grpcx};
use data_encoding::HEXLOWER;
use kinetio_http::grpc;
use kinetio_http::json::{self, ToJson};
use kinetio_http::{Request, Response, StatusCode};

use crate::domain::{fail, secret};

const JSON: &str = "application/json; charset=utf-8";

/// What a kind of refusal is called over HTTP and over gRPC.
struct Kind {
    code: Code,
    http: u16,
    rpc: grpc::Code,
}

static KINDS: LazyLock<Vec<Kind>> = LazyLock::new(|| {
    use grpc::Code as Rpc;
    [
        (Code::INVALID, 400, Rpc::InvalidArgument),
        (*fail::UNSIGNED, 400, Rpc::FailedPrecondition),
        (*fail::NOT_READY, 400, Rpc::FailedPrecondition),
        (Code::UNAUTHORIZED, 401, Rpc::Unauthenticated),
        (*fail::CHALLENGE, 401, Rpc::Unauthenticated),
        (Code::FORBIDDEN, 403, Rpc::PermissionDenied),
        (*fail::ROLE, 403, Rpc::PermissionDenied),
        (*fail::DISABLED, 403, Rpc::PermissionDenied),
        (*fail::SET_UP, 403, Rpc::FailedPrecondition),
        (Code::NOT_FOUND, 404, Rpc::NotFound),
        (Code::CONFLICT, 409, Rpc::AlreadyExists),
        (*fail::TOO_LARGE, 413, Rpc::ResourceExhausted),
        (*fail::MEDIA, 415, Rpc::InvalidArgument),
        (*fail::LOCKED, 429, Rpc::ResourceExhausted),
        (*fail::BUSY, 429, Rpc::ResourceExhausted),
        (*fail::RATE, 429, Rpc::ResourceExhausted),
        (*fail::UNREADABLE, 500, Rpc::FailedPrecondition),
        (Code::CANCELED, 499, Rpc::Cancelled),
        (Code::UNAVAILABLE, 503, Rpc::Unavailable),
        (Code::TIMEOUT, 504, Rpc::DeadlineExceeded),
    ]
    .into_iter()
    .map(|(code, http, rpc)| Kind { code, http, rpc })
    .collect()
});

/// Tells beerus what the refusals of this program are in gRPC. Once, before
/// the first request.
pub fn register() {
    for kind in KINDS.iter() {
        grpcx::register_code(kind.code, kind.rpc);
    }
}

fn kind(code: Code) -> (u16, grpc::Code) {
    KINDS.iter().find(|k| k.code == code).map_or((500, grpc::Code::Internal), |k| (k.http, k.rpc))
}

/// The HTTP status of a refusal.
pub fn status(e: &Error) -> u16 {
    kind(e.code).0
}

/// An error as REST writes it.
struct Body<'a> {
    message: &'a str,
    code: Option<&'static str>,
    request_id: &'a str,
}

impl ToJson for Body<'_> {
    fn write_json(&self, out: &mut Vec<u8>) {
        let mut text = |before: &str, value: &str| {
            out.extend_from_slice(before.as_bytes());
            value.write_json(out);
        };
        text("{\"error\":", self.message);
        text(",\"message\":", self.message);
        if let Some(code) = self.code {
            text(",\"code\":", code);
        }
        text(",\"request_id\":", self.request_id);
        out.extend_from_slice(b"}\n");
    }
}

/// A REST refusal, under a number its log line has too.
pub fn refusal(ctx: &Ctx, e: &Error, status: u16) -> Response {
    if e.code == *fail::ROLE {
        return json(status, short(e));
    }
    let id = secret::random::<8>().map_or_else(|_| String::new(), |id| HEXLOWER.encode(&id));
    let is_fault = e.code == Code::INTERNAL;
    if is_fault {
        ctx.value::<Logger>().cloned().unwrap_or_default().error("a request failed", &[("request_id", &id), ("err", e)]);
    }
    // What went wrong inside is for the log.
    let message = if is_fault { "internal error" } else { &e.message };
    let code = (e.code == *fail::CHALLENGE).then(|| e.code.name());
    let response = Response::new(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        .header("content-type", JSON)
        .header("x-request-id", id.clone())
        .body(json::to_vec(&Body { message, code, request_id: &id }));
    if e.code == *fail::BUSY { response.header("retry-after", "1") } else { response }
}

/// JSON the encoder of the API types made.
pub fn json(status: u16, body: Vec<u8>) -> Response {
    Response::new(StatusCode::from_u16(status).unwrap_or(StatusCode::OK)).header("content-type", "application/json").body(body)
}

/// Turns a request away at the gate, in the protocol it speaks.
pub fn turn_away(req: &Request<'_>, e: &Error, wait: Option<Duration>) -> Response {
    let (http, rpc) = kind(e.code);
    let content_type = req.header("content-type").unwrap_or_default();
    let response = if content_type.starts_with("application/grpc") {
        Response::new(StatusCode::OK)
            .header("content-type", content_type.to_owned())
            .header("grpc-status", (rpc as u8).to_string())
            .header("grpc-message", percent(&e.message))
    } else if req.path().starts_with("/gateon.v1.") {
        let mut body = b"{\"code\":".to_vec();
        connect_name(rpc).write_json(&mut body);
        body.extend_from_slice(b",\"message\":");
        e.message.as_str().write_json(&mut body);
        body.push(b'}');
        json(http, body)
    } else if e.code != Code::UNAUTHORIZED && e.code != Code::UNAVAILABLE {
        json(http, short(e))
    } else {
        refusal(&Ctx::background(), e, http)
    };
    match wait {
        Some(wait) => response.header("retry-after", wait.as_secs().max(1).to_string()),
        None => response,
    }
}

/// What the router says of a path or a method it does not know, as the API
/// says things.
pub fn unknown(response: Response) -> Response {
    let (status, why) = match response.status_code() {
        StatusCode::NOT_FOUND => (404, "there is no such operation"),
        StatusCode::METHOD_NOT_ALLOWED => (405, "this path does not take that method"),
        _ => return response,
    };
    // Every operation answers JSON; only the router does not.
    if response.headers().get("content-type").is_some_and(|t| t.starts_with("application/")) {
        return response;
    }
    let allow = response.headers().get("allow").map(str::to_owned);
    let answer = json(status, short(&Error::new(Code::NOT_FOUND, why)));
    match allow {
        Some(allow) => answer.header("allow", allow),
        None => answer,
    }
}

/// What a request that got no further than the door is told.
fn short(e: &Error) -> Vec<u8> {
    let mut body = b"{\"error\":".to_vec();
    e.message.as_str().write_json(&mut body);
    body.push(b'}');
    body
}

fn connect_name(code: grpc::Code) -> &'static str {
    use grpc::Code as Rpc;
    match code {
        Rpc::InvalidArgument => "invalid_argument",
        Rpc::Unauthenticated => "unauthenticated",
        Rpc::PermissionDenied => "permission_denied",
        Rpc::FailedPrecondition => "failed_precondition",
        Rpc::NotFound => "not_found",
        Rpc::AlreadyExists => "already_exists",
        Rpc::ResourceExhausted => "resource_exhausted",
        Rpc::Cancelled => "canceled",
        Rpc::Unavailable => "unavailable",
        Rpc::DeadlineExceeded => "deadline_exceeded",
        _ => "internal",
    }
}

/// `grpc-message` is ASCII; the rest is percent-encoded.
fn percent(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if matches!(byte, b' '..=b'~') && byte != b'%' {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}
