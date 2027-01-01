# 126. The operator's own modules run in an interpreter in the Rust gateway

Date: 2027-01-01

## Status

Accepted. `sec` drives: a module is foreign code on the way of every request.
`perf` challenges what it takes to start one each time.

## Context

The `wasm` middleware runs a module the operator uploads. The Go gateway uses
wazero, which makes machine code. It bounds neither the time nor the memory of a
module: one that does not end holds its request for ever, and one can ask for
4 GB. When a module fails, the request goes on as if there was none.

## Decision

**The interpreter is `wasmi`.** It is Rust without C, makes no code at run time and
counts steps. We use its portable way of going from step to step, which does not
depend on how the compiler treats calls at the end of a function.

**A module starts anew for every request**, so nothing of one request is in the next.
That takes 2.5 µs for a module with 64 KB of memory and 22 µs with 1 MB.

**Steps and memory are bounded.** A module has 16 MB at most. The first 100,000 steps,
a tenth of a millisecond, are taken where the request is. One that needs more starts
again on another thread with 50 million, about 50 ms. That is safe because nothing a
module asks for is done before it has ended. Of those long runs 2, 4 or 8 are at once
by tier, or `GATEON_WASM_MAX_LONG_RUNS`. What the gateway does for a module costs
steps as well.

**What fails is not passed by.** The request gets a 503 and the log says why. A backend
may trust a header because only the module sets it. If the module did not run, the
header could be the client's.

**A header a module sets is its own.** The client's header of that name, and of one that
some backends take for it, is gone. A module cannot change where a message ends, which
host it is for, or who the client is.

**There is no operating system.** Toolchains find the functions of WASI preview 1 that
they expect. There are the time and random numbers, no files, no network and no
environment. What is printed goes nowhere; `log` is for that.

**A module that cannot run is refused when it is saved**, and the answer names what it
lacks.

## Consequences

- The functions have the names and parameters they had, so modules keep working.
- Heavy arithmetic is slower than in machine code. Modules look at headers and paths.
- `_initialize` is called where a module has it, as WASI asks. The Go gateway did not.
- What `record_threat` reports is written to the log until the threat store is there.
