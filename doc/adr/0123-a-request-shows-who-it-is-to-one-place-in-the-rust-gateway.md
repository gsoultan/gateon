# 123. A request shows who it is to one place in the Rust gateway

Date: 2027-01-01

## Status

Accepted. `sec` drives: this is what guards a route. `perf` challenges what it
costs each request.

## Context

In the Go gateway every kind of sign-in is its own handler. Each finds the
token, maps claims to headers, deals with a browser's preflight and answers in
its own way, and the defects were where they differed: one forgot to remove a
forged identity header, another let a token without an end live for ever.

Policies are written in CEL, which cel-go evaluates. There is no CEL library for
Rust that is small, has no `unsafe` code of its own to review and bounds what an
evaluation costs, and the gateway needs a small part of the language.

## Decision

**What a route checks credentials with is one value, `usecase/link/caller.rs`.**
Passwords, API keys, tokens with a secret, PASETO, published keys and
introspection all answer one question, with claims or with a refusal. Finding the
credential, the headers made of claims, the dry run and the refusal are written
once, in `transport/traffic/guards.rs`.

**A header that only the gateway may send is taken from the client in every
spelling**, with `_` and `.` for `-`, before anything else happens. That holds
for claims, for what a forward-auth service says and for who signed in.

**A preflight passes a guard only when a CORS middleware of the same route
answers it.** If none did, the refusal it was spared is its answer. It never
reaches the backend without credentials.

**Keys that an issuer publishes are fetched by the first request that needs
them, and by one at a time.** They are good for an hour. When the issuer cannot be
reached they are used for a day and not for ever, since a withdrawn key would
be good again for as long as its issuer is kept away. A token that names an
unknown key has them fetched anew at most every 30 seconds.

**Services asked about each request are reached like backends**, over kept
connections of each core (`usecase/asked.rs`). What is asked once in a while goes
through the proxy the environment names, as the rest of the gateway's own calls.
An introspection or forward-auth service behind such a proxy is not reached.

**A sign-in in the browser has one secret, in a cookie.** The state, the nonce
and the PKCE verifier are hashes of it, each with its own label, so nothing is
kept in the gateway for a sign-in that has begun.

**Policies have their own evaluator, `domain/expression`.** It reads an
expression when the middleware is saved and refuses what could never work. An
evaluation costs steps, 1,000,000 at most (`GATEON_POLICY_CEL_COST_LIMIT`), and
neither reading nor evaluating goes deeper than 48 levels.

**The country database is held in memory when a list of countries is in
force**, 256 MiB at most, and looked up without allocating.

## Consequences

- A JWT without `exp` is refused.
- A body that is larger than a forward-auth service is sent is refused with 413.
  Go sent the service the beginning of it and the backend all of it.
- CEL's timestamps, durations, byte strings and `type()` are refused when the
  policy is saved. Names of headers are the same in any case, and whole numbers
  in claims are whole.
- `X-Real-Ip` and `X-Forwarded-For` in a policy are the gateway's word, and not
  the client's.
- `tls_binding` refuses every bound session and `xfcc` only removes the header
  until kinetio-http shows client certificates.
- Secrets in Vault or AWS, revocation lists and API keys in Redis are not read
  yet. Such a route turns everybody away.

## Related

- ADR 0015, 0043, 0051, 0052, 0122.
