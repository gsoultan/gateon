// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Binding an operation once, for REST and for RPC, with one answer to who
//! may call it.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use beerus::grpcx::{self, Interceptor};
use beerus::httpx::{HttpInput, Layer, Router};
use beerus::{Code, Ctx, Endpoint, Error, Logger, Middleware, Op, Result, middleware, wrap};
use kinetio_http::json::Parser;
use kinetio_http::protobuf::Message;
use kinetio_http::{Request, Response, StatusCode};

use super::answer;
use super::caller::Caller;
use crate::domain::role::{self, Action, Resource};
use crate::domain::{fail, token::Session};
use crate::usecase::{Control, Note};

beerus::grpc_service!(pub ApiService = "gateon.v1.ApiService");

/// How long an operation may take. What it started on the database goes on.
const PATIENCE: Duration = Duration::from_secs(60);

/// Who may call an operation.
#[derive(Clone, Copy, Debug)]
pub enum Access {
    /// Anyone, so many times a minute: these check passwords and codes, or
    /// come before there are any.
    Anyone,
    /// Everyone with a session.
    SignedIn,
    /// Whose role allows it.
    Role(Action, Resource),
    /// An administrator, whatever the role policies say of the others.
    Administrator(Action, Resource),
}

impl Access {
    fn check(self, control: &Control, caller: &Caller) -> Result<()> {
        match self {
            Self::Anyone => Ok(()),
            Self::SignedIn => caller.signed_in().map(drop),
            Self::Administrator(action, resource) => {
                may(control, caller.signed_in()?, action, resource)?;
                if caller.is_admin() { Ok(()) } else { Err(Error::new(Code::FORBIDDEN, "admin role required")) }
            }
            Self::Role(action, resource) => may(control, caller.signed_in()?, action, resource),
        }
    }
}

/// Whether the role of `session` allows it.
///
/// # Errors
/// [`fail::forbidden`].
pub fn may(control: &Control, session: &Session, action: Action, resource: Resource) -> Result<()> {
    let config = control.config();
    if role::is_allowed(config.rbac.as_ref(), &session.role, action, resource) { Ok(()) } else { Err(fail::forbidden()) }
}

/// Where an operation runs.
#[derive(Clone, Debug)]
pub struct At {
    /// The request's context.
    pub ctx: Ctx,
    /// What it works on.
    pub control: Arc<Control>,
    /// Who asks.
    pub caller: Caller,
}

impl At {
    /// Whether an administrator asks.
    pub fn is_admin(&self) -> bool {
        self.caller.is_admin()
    }

    /// Whether the caller's role allows it.
    pub fn may(&self, action: Action, resource: Resource) -> bool {
        self.caller.session.as_ref().is_some_and(|s| may(&self.control, s, action, resource).is_ok())
    }

    /// Runs `work` where it may block.
    ///
    /// # Errors
    /// Those of `work`.
    pub async fn run<T: Send + 'static>(&self, work: impl FnOnce(&Control) -> Result<T> + Send + 'static) -> Result<T> {
        self.control.run(work).await
    }

    /// Runs `work`, and writes down in the audit trail that the caller did
    /// it once it is done. Both go to their end when the caller hangs up, or
    /// hanging up would be the way to leave no trace.
    ///
    /// # Errors
    /// Those of `work`.
    pub async fn change<T: Send + 'static>(
        &self,
        (action, resource): (&'static str, &'static str),
        details: impl FnOnce(&T) -> String + Send + 'static,
        work: impl FnOnce(&Control) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let note = self.says(action, resource, String::new());
        self.run(move |control| work(control).inspect(|done| control.note(Note { details: details(done), ..note }))).await
    }

    /// Runs `work` to its end, also when the caller hangs up.
    ///
    /// # Errors
    /// Those of `work`.
    pub async fn to_its_end<T: 'static>(&self, work: impl Future<Output = Result<T>> + 'static) -> Result<T> {
        kinetio::spawn(work).await.map_err(|_| Error::internal_msg("the operation broke off"))?
    }

    /// What the caller did, for the audit trail.
    pub fn says(&self, action: &'static str, resource: &'static str, details: String) -> Note {
        let who = self.caller.session.as_ref().map_or_else(String::new, |s| s.username.clone());
        Note { who, ip: self.caller.ip, action, resource, details }
    }
}

/// Reads an operation's request out of a REST one.
pub type Decode<Q> = fn(&HttpInput<'_>) -> Result<Q>;

/// The operations of the management API.
#[derive(Debug)]
pub struct Api {
    pub(super) control: Arc<Control>,
    shared: Vec<Middleware>,
    pub(super) rest: Router,
    pub(super) rpc: grpcx::Service<ApiService>,
    /// The paths of the operations that are [`Access::Anyone`]'s.
    pub(super) open: BTreeSet<String>,
}

impl Api {
    /// None yet.
    pub fn new(control: Arc<Control>, log: Logger) -> Self {
        let shared = vec![middleware::recover(log.clone()), middleware::timeout(PATIENCE)];
        let rest = Router::new();
        rest.layer(rest_caller(control.clone(), log));
        // An operation that takes long is under no limit, and every other one
        // is under its own.
        let rpc = grpcx::Service::new(shared.split_last().map_or(&[], |(_, rest)| rest));
        let control_of_rpc = control.clone();
        rpc.intercept(Interceptor::new(async move |ctx: Ctx, req: &Request<'_>| {
            Ok(ctx.with_value(Caller::of(req, &control_of_rpc).await?))
        }));
        Self { control, shared, rest, rpc, open: BTreeSet::new() }
    }

    /// Begins an operation, which every protocol gets under this one rule.
    pub fn op<Q>(&mut self, name: &'static str, access: Access) -> Operation<'_, Q> {
        Operation {
            api: self,
            name,
            access,
            routes: Vec::new(),
            status: answer::status,
            shape: Shape { status: 200, media: "application/json", file: None },
            is_long: false,
        }
    }
}

/// Adds who is calling to every REST request, and the cookies to its answer.
fn rest_caller(control: Arc<Control>, log: Logger) -> Layer {
    Layer::new(async move |ctx: Ctx, req: &Request<'_>, inner: beerus::httpx::Inner<'_>| {
        let ctx = ctx.with_value(log.clone());
        match Caller::of(req, &control).await {
            Ok(caller) => {
                let response = inner.run(ctx.with_value(caller.clone())).await;
                caller.take_cookies().into_iter().fold(response, |response, cookie| response.header("set-cookie", cookie))
            }
            Err(e) => answer::refusal(&ctx, &e, answer::status(&e)),
        }
    })
}

/// How an operation answers over REST when it is done.
#[derive(Clone, Copy, Debug)]
struct Shape {
    status: u16,
    media: &'static str,
    file: Option<&'static str>,
}

impl Shape {
    fn answer(self, body: Vec<u8>) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::OK);
        if status == StatusCode::NO_CONTENT {
            return Response::new(status);
        }
        let response = Response::new(status).header("content-type", self.media).body(body);
        match self.file {
            Some(file) => response.header("content-disposition", format!("attachment; filename={file}")),
            None => response,
        }
    }
}

/// An operation being bound.
pub struct Operation<'a, Q> {
    api: &'a mut Api,
    name: &'static str,
    access: Access,
    routes: Vec<(&'static str, Decode<Q>)>,
    status: fn(&Error) -> u16,
    shape: Shape,
    is_long: bool,
}

impl<Q: Clone + 'static> Operation<'_, Q> {
    /// Answers `pattern` too, such as `GET /v1/users`.
    pub fn rest(mut self, pattern: &'static str, decode: Decode<Q>) -> Self {
        self.routes.push((pattern, decode));
        self
    }

    /// The REST status of its refusals, where it is not the usual.
    pub fn status(mut self, status: fn(&Error) -> u16) -> Self {
        self.status = status;
        self
    }

    /// It takes as long as it takes, such as a download.
    pub fn long(mut self) -> Self {
        self.is_long = true;
        self
    }

    /// Over REST it answers 204 and nothing else.
    pub fn empty(mut self) -> Self {
        self.shape.status = 204;
        self
    }

    /// Over REST it answers 201: there is something new.
    pub fn created(mut self) -> Self {
        self.shape.status = 201;
        self
    }

    /// Its REST answer is of this type instead of JSON.
    pub fn of_type(mut self, media: &'static str) -> Self {
        self.shape.media = media;
        self
    }

    /// A browser saves its REST answer under this name.
    pub fn download(mut self, file: &'static str) -> Self {
        self.shape.file = Some(file);
        self
    }

    /// What it does, for every protocol.
    pub fn run<A: Message + 'static>(self, work: impl AsyncFn(At, Q) -> Result<A> + 'static)
    where
        Q: Message,
    {
        let (rpc, name) = (self.api.rpc.clone(), self.name);
        let limit = if self.is_long { None } else { self.api.shared.last().cloned() };
        let endpoint = self.bind(work);
        rpc.unary(name, wrap(Op::new("gateon", name).on("grpc"), endpoint, limit.as_slice()));
    }

    /// What it does, where the API describes no such RPC, or one that
    /// answers otherwise.
    pub fn run_rest<A: Message + 'static>(self, work: impl AsyncFn(At, Q) -> Result<A> + 'static) {
        self.bind(work);
    }

    /// What it does, where REST answers with JSON no message describes.
    pub fn run_json(self, work: impl AsyncFn(At, Q) -> Result<Vec<u8>> + 'static) {
        self.bind_as(work, Ok);
    }

    fn bind<A: Message + 'static>(self, work: impl AsyncFn(At, Q) -> Result<A> + 'static) -> Endpoint<Q, A> {
        self.bind_as(work, |answer| gateon_proto::json::encode(&answer).map_err(Error::internal))
    }

    fn bind_as<A: 'static>(
        self,
        work: impl AsyncFn(At, Q) -> Result<A> + 'static,
        encode: fn(A) -> Result<Vec<u8>>,
    ) -> Endpoint<Q, A> {
        let (control, access) = (self.api.control.clone(), self.access);
        let endpoint = Endpoint::new(async move |ctx: Ctx, request: Q| {
            let caller = Caller::in_ctx(&ctx)?.clone();
            access.check(&control, &caller)?;
            work(At { ctx, control: control.clone(), caller }, request).await
        });
        if matches!(access, Access::Anyone) {
            let paths = self.routes.iter().filter_map(|(pattern, _)| pattern.split_once(' ')).map(|(_, path)| path.to_owned());
            self.api.open.extend(paths);
            self.api.open.insert(format!("/gateon.v1.ApiService/{}", self.name));
        }
        // The limit on time is the last of them.
        let all = self.api.shared.as_slice();
        let shared = if self.is_long { all.split_last().map_or(all, |(_, rest)| rest) } else { all };
        for (pattern, decode) in self.routes {
            let endpoint = wrap(Op::new("gateon", self.name).on("http"), endpoint.clone(), shared);
            let (status, shape, control) = (self.status, self.shape, self.api.control.clone());
            self.api.rest.handle_fn(pattern, async move |ctx: Ctx, req: &Request<'_>| {
                let answered = async {
                    // First of all: who may not do this learns nothing of
                    // what is wrong with the body, and has none of it read.
                    access.check(&control, Caller::in_ctx(&ctx)?)?;
                    let request = decode(&HttpInput::new(req))?;
                    encode(endpoint.call(ctx.clone(), request).await?)
                };
                match answered.await {
                    Ok(body) => shape.answer(body),
                    Err(e) => answer::refusal(&ctx, &e, status(&e)),
                }
            });
        }
        endpoint
    }
}

/// The whole body as JSON; no body is an empty request.
///
/// # Errors
/// [`beerus::Code::INVALID`].
pub fn json<Q: Message + Default>(input: &HttpInput<'_>) -> Result<Q> {
    let mut request = Q::default();
    let body = input.body();
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(request);
    }
    let mut parser = Parser::new(body);
    request.merge_json(&mut parser).and_then(|()| parser.finish()).map_err(|e| fail::invalid(format!("invalid json: {e}")))?;
    Ok(request)
}

/// Nothing is asked.
///
/// # Errors
/// None.
pub fn nothing<Q: Default>(_: &HttpInput<'_>) -> Result<Q> {
    Ok(Q::default())
}

/// A query parameter, once; empty when it is not there.
pub fn text(input: &HttpInput<'_>, name: &str) -> String {
    input.query(name).into_iter().next().map(std::borrow::Cow::into_owned).unwrap_or_default()
}

/// A number in the query; 0 when it is not there or not one.
pub fn number(input: &HttpInput<'_>, name: &str) -> i32 {
    text(input, name).parse().unwrap_or(0)
}
