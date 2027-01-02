// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Giving a second opinion to gateways on other hosts.

use kinetio_http::json::{Value, to_vec};
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{HeaderList, Method, Request, Response, Service, StatusCode};

use super::answer;
use crate::domain::example::Sample;
use crate::domain::verdict::written;
use crate::usecase::Judge;

/// Where it is asked for.
const PATH: &str = "/v1/advise";
/// How many requests may be in one question.
const MOST: usize = 256;

fn why(status: u16, text: &str) -> Response {
    answer::json(status, to_vec(&Value::Object(vec![("error".into(), Value::String(text.into()))])))
}

/// A judge who is asked over HTTP.
#[derive(Debug)]
pub struct Advice(pub Judge);

impl Advice {
    /// Why nobody listens to this.
    fn refusal(&self, req: &Request<'_>) -> Option<StatusCode> {
        if req.method() != Method::Post || req.path() != PATH {
            return Some(StatusCode::NOT_FOUND);
        }
        let token = req.header("authorization").and_then(|given| given.strip_prefix("Bearer "));
        (!token.is_some_and(|token| self.0.knows(token))).then_some(StatusCode::UNAUTHORIZED)
    }
}

impl Service for Advice {
    async fn call(&self, req: Request<'_>) -> Response {
        if let Some(status) = self.refusal(&req) {
            return Response::new(status);
        }
        let all = match Sample::read(req.body()) {
            Ok(all) if all.len() > MOST => return why(413, &format!("at most {MOST} requests are judged at once")),
            Ok(all) => all,
            Err(e) => return why(400, &format!("the batch could not be read: {}", e.message)),
        };
        answer::json(200, written(&self.0.judge(all).await))
    }

    /// A stranger is told so before anything of what they send is kept.
    fn is_stream(&self, req: &Request<'_>) -> bool {
        self.refusal(req).is_some()
    }

    async fn call_stream(&self, req: Request<'_>, _: BodyReader, response: ResponseWriter) {
        response.respond(self.refusal(&req).unwrap_or(StatusCode::NOT_FOUND), HeaderList::default());
    }
}

#[cfg(test)]
mod tests {
    use beerus::{Logger, Result};
    use kinetio::net::{TcpListener, TcpStream};
    use kinetio_http::{Config, CoreServer};

    use super::*;

    const SAMPLE: &str = r#"{"id":"7","target":"/","args":{"q":"1' UNION SELECT password FROM users--"}}"#;

    /// The status and the body of what is answered, with the length that was
    /// said of a body of which only `sent` is sent.
    async fn asked(head: &str, length: usize, sent: &str) -> Result<(String, String)> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let advice = Advice(Judge::new("t0ken", 4, None, &Logger::default()).await?);
        let served =
            kinetio::spawn(async move { drop(CoreServer::new(advice, Config::default()).listen(listener).serve().await) });
        let stream = TcpStream::connect(addr).await?;
        let (line, more) = head.split_once('\n').unwrap_or((head, ""));
        let request = format!("{line} HTTP/1.1\r\nhost: a\r\nconnection: close\r\ncontent-length: {length}\r\n{more}\r\n{sent}");
        stream.write_all(request.into_bytes()).await.0?;
        let mut answer = Vec::new();
        while let (Ok(1..), piece) = stream.read(Vec::with_capacity(4096)).await {
            answer.extend(piece);
        }
        served.abort();
        let answer = String::from_utf8_lossy(&answer).into_owned();
        let (head, body) = answer.split_once("\r\n\r\n").unwrap_or((&answer, ""));
        Ok((head.split(' ').nth(1).unwrap_or_default().to_owned(), body.to_owned()))
    }

    #[test]
    fn whoever_has_the_token_is_answered() -> Result<()> {
        let head = "POST /v1/advise\nAuthorization: Bearer t0ken\r\n";
        kinetio::block_on(async {
            let batch = |count: usize| format!(r#"{{"samples":[{}]}}"#, vec![SAMPLE; count].join(","));
            let whole = async |body: &str| asked(head, body.len(), body).await;
            let (status, body) = whole(&batch(1)).await?;
            assert!(
                status == "200" && body.starts_with(r#"{"verdicts":[{"id":"7","label":"sqli","score":90,"reason":"rule "#),
                "{body}"
            );
            assert_eq!(whole("{}").await?, ("200".into(), r#"{"verdicts":[]}"#.into()));
            assert_eq!((whole(&batch(MOST)).await?.0.as_str(), whole(&batch(MOST + 1)).await?.0.as_str()), ("200", "413"));
            let (status, body) = whole("nonsense").await?;
            assert!(status == "400" && body.contains("the batch could not be read: it is not JSON"), "{body}");
            Ok(())
        })
    }

    #[test]
    fn a_stranger_is_told_so_before_the_body_has_come() -> Result<()> {
        kinetio::block_on(async {
            for (head, status) in [
                ("POST /v1/advise\n", "401"),
                ("POST /v1/advise\nAuthorization: Bearer t0ke\r\n", "401"),
                ("POST /v1/advise\nAuthorization: t0ken\r\n", "401"),
                ("GET /v1/advise\nAuthorization: Bearer t0ken\r\n", "404"),
                ("POST /v1/advise/\nAuthorization: Bearer t0ken\r\n", "404"),
            ] {
                assert_eq!(asked(head, 500_000, "{").await?, (status.into(), String::new()), "{head}");
            }
            Ok(())
        })
    }
}
