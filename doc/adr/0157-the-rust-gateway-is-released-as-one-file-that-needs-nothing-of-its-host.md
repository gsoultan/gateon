# 157. The Rust gateway is released as one file that needs nothing of its host

Date: 2027-01-02

## Status

Accepted. It is built and tried by CI, and not released: what ships is the Go
gateway until the Rust one takes its place.

## Context

The Go gateway is one file without C in it. It runs on any Linux, and in an
image that has no shell and no library (ADR 0065), as a user that is not root.
The archives, the packages, the image, the self-upgrade and its rollback all
rest on that one file.

The Rust gateway has C in it: SQLite, and the cryptography of AWS-LC with its
assembly. Built the usual way it needs the C library of the host, in the version
of the machine that built it or a newer one.

## Decision

**musl is in the program.** It is built for `x86_64-unknown-linux-musl` and
`aarch64-unknown-linux-musl`, and is a file that needs no library. Zig brings the
C compiler for both, so one machine builds both. Its version and that of
cargo-zigbuild are pinned with their hashes in `rust/zig.txt`.

**mimalloc is the allocator.** The one of musl is slow when many small pieces
come and go. Measured with one route to one backend, two cores for the gateway,
64 connections and small answers, in requests per second over rounds of four
seconds:

| Build | Requests per second | p99 | Memory |
|---|---|---|---|
| glibc | 94,000 to 100,000 | 4.6 ms | 176 MB |
| musl | 74,000 to 76,000 | 6.1 ms | 54 to 92 MB |
| musl and mimalloc | 93,000 to 103,000 | 4.7 ms | 142 to 164 MB |

It is C as well, which two parts of the program already were. Version 0.1 of the
crate is used. The first release under the name by mimalloc's own authors, 3.7,
was ten days old at the time of writing.

**What a release holds is said once.** `.goreleaser.yaml` stays the description
of the archives, the packages, their list and its signature.
`rust/goreleaser.yaml` has only how the program is built, and
`scripts/goreleaser-rust.sh` puts the one into the other. When the Rust gateway
is released, those keys move over and both files go.

**The program says what it is made of.** `cargo-auditable` writes the list of
its crates and their versions into it. Without that the SBOM of a release was
empty, and a scanner of the image found nothing wrong because it found nothing.

**The image is the same image.** `packaging/image/build.sh` takes the program
out of the archives. Of a Rust one it asks that it is for the right architecture,
needs no library, carries the release's version and says what it is made of.

**The packages are tried where they are used.** `scripts/packages-check.sh`
installs the `.deb` and the `.rpm` in containers that run systemd. There the
gateway has to start as its own user within the limits of its unit, refuse no
client while it restarts, come back after it was killed, and leave its data when
the package is removed. CI does this for each change, in the job
`rust-packages`, and starts the image on both architectures.

## Consequences

- Names are looked up by musl. It reads `/etc/hosts` and `/etc/resolv.conf` and
  none of the modules of `nsswitch.conf`, as the Go gateway without C did.
- A release build takes about six minutes for each architecture, since the whole
  program is optimized as one. Tests are done with the usual build.
- There is no build with a profile (PGO) yet, which the Go gateway has.
- The `Dockerfile` at the top of the repository builds the Go gateway from its
  source. It changes with the switch.
