# 159. A row for a learned model has every rule that matches

Date: 2027-01-02

## Status

Accepted

## Context

`gateon advisory-worker` gives a second opinion on requests that a gateway on
another host let through (ADR 0104), by the gateway's own rules with nothing
switched off, or by a model on a mimir-server. `gateon export-waf-features`
writes the rows that such a model is taught on (ADR 0110). They were the last
commands that only the Go binary had.

Eight columns of a row count the rules that matched, by what they look for.
The model was to weigh them "instead of taking the first rule that fires".
Comparing both programs on 18 829 requests showed that no row of Go ever
counts more than one. The engine stops at the first rule that refuses, also
where it only watches, so the first one is all a row has. Three things follow:

1. An attack that twenty rules see and a mistake that one rule sees are the
   same row.
2. Which rule is first can depend on which header is looked at first. Go looks
   at them in no order, so it makes another row of the same request the next
   time: 54 of 20 600 in one try.
3. A rule that is not counted, because it says something of the client and not
   of the request, can be the first. Then the row says that nothing was found.
   A request that says it comes from Nikto was such a row.

## Decision

**A scan goes on after a rule that refuses** (`Policy::finds_all`). The rules
are the same; those that would refuse say what they found instead. A judge by
rules still stops at the first, for its answer names one.

**All else in a row is as in Go.** With the engine stopping as it does there,
every row was the same at each of the four paranoia levels, 28 000 rows at
each, for requests with one header or none.

**An opinion by rules is called what the rule looks for**, such as `sqli`. Go
has the name of the category there with capitals, which its own check of
labels refuses, so every opinion was called `waf_rule`.

**The worker tells a stranger so before it reads what they send.** Go did that
as well; here it is a test.

**It says when it listens without TLS where others can reach it**, for then
the token and the requests are readable on the way.

## Consequences

- A model that was taught on rows of the Go binary does not fit. Write the rows
  again and teach it again. The columns have the same names and order.
- More requests that are called clean are left out of the rows, because more
  rules are heard. Of the 10 473 requests of gwaf's benign corpus it is 2
  instead of 1.
- No request that Go finds nothing in has lost that in the benign corpus: 9201
  rows have no rule in either.
- A scan of one request takes longer than a judgement. It is done on the
  worker's host, and never in the way of a request.
- `advisory-worker` needs none of the gateway's settings and no database.
- An empty method is the same as `GET` when requests are counted as being like
  each other.
