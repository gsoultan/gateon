# 146. The Rust gateway says which variables it does not read

Date: 2027-01-02

## Status

Accepted. `ops` drives; `sec` challenges. It carries ADR 0042, ADR 0049 and ADR 0056 over to Rust.

## Context

The Go gateway reads some 170 variables, and the Rust one ignored about 70 of them without a word. An
operator who set a limit or a key believed that it was there. The seed of the container image was among
them, so a new volume came up without the settings that were mounted for it.

## Decision

**A variable whose name begins with `GATEON_` and that nobody has read is named in the log at the
start.** What is read is noted as it is asked for, so no list has to be kept. Those that a secret in the
settings refers to, or that a middleware may use, are read elsewhere and are not named.

These are read now:

- `GATEON_AUDIT_SIGNATURE_KEY` and `GATEON_POW_SECRET`, where the settings name no value of their own.
  The file gets a reference and never the value.
- `GATEON_PREVIOUS_SESSION_KEY`. Second factors under the key before move to the one in force. When
  some are under neither, the log says how many accounts cannot sign in, and how to help them.
- `GATEON_GLOBAL_CONFIG_SEED`, once, where there is no `global.json`. One that is there and cannot be
  read stops the start.
- `GATEON_GEOIP_DB_PATH` and `GATEON_GEOIP_COUNTRY_DB_PATH`, where the settings name no file.
- `GATEON_MAX_HEADER_BYTES`, on entrypoints and the management listener, and
  `GATEON_H2_MAX_CONCURRENT_STREAMS` on entrypoints.

A number that is none keeps the gateway from starting, as with the others. The Go gateway warned and
went on with its own.

## Consequences

- A seeded gateway over a database with accounts is set up: the Rust gateway asks the database, so there
  is nothing to adopt as in ADR 0056.
- The SIEM export, the integrity check of files, and the limits on HTTP/2 resets and on clients that
  have sent nothing yet are still to come. Until then their variables are in that line of the log.
