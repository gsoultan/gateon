# 111. The database is reached through storm, one table at a time

Date: 2026-12-05

## Status

Accepted (staged). `data` drives: every query the management database answers
moves. `perf` challenges what the generated code costs against hand-written
`database/sql`, `mem` a second Postgres pool, `ops` a new generator in the
build, and `arch` co-signs where the code lives. No trust boundary moves: the
same process reaches the same database with the same credentials.

## Context

Every store in gateon writes its own SQL as strings, binds by position, and
scans by position: about 260 statements in 25 files, each rebound per dialect
by `Dialect.Rebind`. Nothing checks a statement against the schema until it
runs. A column renamed in a migration and missed in one query is found by
whoever runs that path first, and the schema has already drifted between the
two engines in ways no test noticed.

storm (github.com/gsoultan/storm) is the compile-time ORM the same author
keeps. A table is a Go struct with a `Schema` method; `storm generate` emits a
package per table whose queries are built, bound and scanned without
reflection, for one engine chosen at generate time. `storm verify -stale`
fails when the generated code no longer matches the model, and storm's
`migrate` package diffs a model against a live database on either engine.

Two things kept gateon off storm until v2.1.3: it had no Go type for a
`TIMESTAMP` without a zone, which most of gateon's columns are, and on SQLite
it reported every label difference between gateon's DDL and its own (INTEGER
for BIGINT, an inline UNIQUE for a named one) as a change. Both were fixed in
storm for this (storm PR 70, released in v2.1.3).

## Decision

**storm v2.1.3, one table at a time.** Each stage moves one area's tables and
nothing else, in a pull request of its own: API tokens first, because it is
small and has a full test suite; then the config stores, auth, the WAF, the
server, telemetry, and last the removal of `lib/pq`.

**The migrations still own the schema.** `internal/db/migrations.go` keeps
creating and altering every table, as before, and a shipped migration is
still never edited. The models in `internal/db/model` *describe* the schema
to storm; they do not change it, and `storm diff` is not used to write
migrations. `TestTheModelsAreWhatTheMigrationsBuild` migrates an empty SQLite
and an empty Postgres database and fails if storm would change anything in a
table a model declares. A model and a migration that disagree fail there, not
in production.

**Generated code is committed, per engine.** `make storm` writes
`internal/db/gen/pg` and `internal/db/gen/sqlite`; `make check-storm` (in
`make sec` and CI) fails if either is stale. Committed rather than generated
in CI like `proto/`, because generation runs the models in a bootstrap
program and the output is what a reviewer needs to read: the SQL each call
sends. storm writes no license header, so `check-security-invariants.sh`
exempts a file under `internal/db/gen` that begins with storm's
`Code generated` line, and only that file.

**A store chooses the engine's package once.** The two generated `Row` types
are distinct types with the same fields, so a store keeps one unexported
record of those fields and a small interface with one implementation per
engine (`pgrows.go`, `sqliterows.go` for API tokens), picked in its
constructor. The store's own logic, and its tests, are written once; the
tests run on both engines.

**`internal/db/stormdb` hands a store its executor.** It sits beside
`internal/db`, which is at the ten-file limit, and reuses what `db.Open`
already opened:

- *SQLite*: storm runs over `database/sql`, so it wraps the same `*sql.DB`:
  one pool, one set of pragmas, the same file permissions.
- *Postgres*: storm speaks the wire protocol through caduceus, which
  `database/sql` cannot carry, so there is a second pool to the same server.
  It is capped at **2** connections, keeps **no** prepared statements (a
  PgBouncer in transaction mode moves a client between server connections,
  the reason `lib/pq` runs with `binary_parameters`), and pins `TimeZone` to
  UTC as `lib/pq`'s sessions are. `lib/pq`-only settings are removed from the
  URL before caduceus sees it, because it would send them to the server as
  startup parameters. The owner of the store closes it: `auth.Manager.Close`.

**SQLite instants are stored in one form.** storm writes
`2006-01-02T15:04:05.000000000Z`; the `database/sql` driver wrote
`time.Time.String()`, `2026-12-05 13:01:02 +0000 UTC`. SQLite compares the
text, and a space sorts before `T`, so on one day the two forms disagree on
order. Each stage adds a migration that rewrites its tables' instants into
storm's form on SQLite and does nothing on Postgres, which stores an instant.
Migration 73 does it for `api_tokens`.

## Cost

The generated packages replace hand-written statements one for one: one
round trip per call, as before. Neither the API-token store nor anything else
moved in this stage is on the request path; a token is read once per scrape
and its last use written at most once a minute.

On Postgres the gateway may hold two more server connections than before,
until `lib/pq` is removed in the last stage and storm's pool takes its size
from `db.PoolLimits`. Two is a constant, not a tunable: it is sized for the
tables on storm, not for the operator's load, and it goes away when the pools
become one.

## Upgrade and rollback

Migration 73 only rewrites text into a form the previous release's driver also
reads as the same instant, and changes no column, so the release before this
one starts on what it leaves (`make check-compat`). A token created while
rolled back is written in the old form again; until the next upgrade, it can
list out of order against tokens of the same day. Nothing compares these
columns in SQL, so order in the dashboard list is all it touches.

## Consequences

- A query against a column that does not exist no longer compiles.
- A store moved to storm is tested on SQLite and Postgres by the same test.
- Until the last stage, gateon reaches Postgres through two drivers.
- `internal/db/model` will outgrow ten files; when it does, models are grouped
  per area in files of their own, not split across packages, because storm
  generates from one model package.

## Rejected

- **Moving every store at once.** 260 statements across 25 files in one
  change cannot be reviewed, and a regression in it cannot be bisected.
- **Letting storm own the schema** (`storm diff` writing migrations). gateon's
  migrations carry data fixes and two engines' DDL that a model cannot
  express, and a shipped migration is never edited. The drift test gives the
  same guarantee without moving ownership.
- **Generating in CI and not committing**, as `proto/` is. The output is the
  SQL a reviewer must read, and generation needs the models to compile first.
- **One generated package for both engines.** storm generates for one engine
  at a time; its SQLite and Postgres statements differ in placeholders,
  locking and types.
