# syntax=docker/dockerfile:1
#
# Multi-stage production build for gateon. It reproduces the CI pipeline so the
# image is self-contained (the embedded UI, generated proto bindings, and eBPF
# loader bindings are produced here rather than relying on committed artifacts):
#   1. ui      — build the React/Vite dashboard with Bun.
#   2. builder — generate proto + eBPF bindings, embed the UI, build a static,
#                CGO-free, PGO-optimized binary.
#   3. runtime — distroless static, non-root.
#
# Build from the repo root:  make docker   (or: docker build -t gateon:latest .)
#
# The ui and builder stages run on the machine doing the build and the binary
# is cross-compiled for each --platform target, so a multi-arch image needs no
# emulation: the binary is CGO-free and the eBPF object is compiled for the BPF
# target, not the host's. VERSION is what the binary reports -- the release
# without its "v", as goreleaser stamps the release binaries:
#   docker buildx build --platform linux/amd64,linux/arm64 --build-arg VERSION=2.7.0 .
# A builder with about 2 GB of memory -- podman's default machine -- has the
# compiler killed building several packages at once; with podman, add
# --env GOFLAGS=-p=1 to build one at a time.

# ---- Stage 1: UI ------------------------------------------------------------
FROM --platform=$BUILDPLATFORM oven/bun:1 AS ui
WORKDIR /ui
# Install deps first for layer caching, then build.
COPY ui/package.json ui/bun.lock* ./
RUN bun install
COPY ui/ ./
RUN bun run build

# ---- Stage 2: builder -------------------------------------------------------
# bookworm + clang/llvm/libbpf lets `go generate` compile the XDP program so the
# Linux build (manager_linux.go) links the bpf2go loader. Pinned to go.mod's
# exact Go, not the minor tag: the base image sets GOTOOLCHAIN=local, so a
# golang:1.27 that still resolves to an older patch than go.mod fails the build.
FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm AS builder
# nodejs is here for `buf generate` below: the TypeScript stubs are produced by
# protoc-gen-es / protoc-gen-connect-es, which are node scripts under
# ui/node_modules/.bin (`#!/usr/bin/env node`). Without node on PATH `buf
# generate` fails with "env: 'node': No such file or directory", which is what
# broke a plain `docker build .` / `make docker` -- release builds through
# .github/ci/Dockerfile.ci and so never exercised this path. It lands only in
# the throwaway builder stage; the distroless runtime image is unchanged.
RUN apt-get update && apt-get install -y --no-install-recommends \
        clang llvm libbpf-dev libelf-dev linux-libc-dev make nodejs \
    && rm -rf /var/lib/apt/lists/*
# <asm/*.h>, which <linux/types.h> includes, sits under the multiarch triplet,
# off clang's default search path. gcc-multilib used to place it, but exists
# only on amd64, so the build failed on any arm64 host -- which, with this
# stage running on the build machine, is every build on Apple silicon. Naming
# both triplets works on either; clang ignores the absent one. This is what
# ci.yml, release.yml and internal/ebpf/Dockerfile.gen already do.
ENV CPATH=/usr/include/x86_64-linux-gnu:/usr/include/aarch64-linux-gnu
ENV BPF2GO_CC=clang BPF2GO_STRIP=llvm-strip

WORKDIR /src
# Module cache layer.
COPY go.mod go.sum ./
RUN go mod download

# proto + grpc + buf code generators. Versions come from the `tool` directive in
# go.mod, so they are locked in go.sum and reviewed like any other dependency.
# `@latest` meant the image pulled whatever upstream had tagged at build time:
# the image was not reproducible, and a compromised upstream tag would have been
# compiled straight into the shipped binary — in a process that terminates TLS
# and sees every request.
COPY go.mod go.sum ./
RUN go install tool
ENV PATH="/go/bin:${PATH}"

COPY . .
# Bring in the compiled UI and embed it (sync_assets copies ui/dist ->
# internal/ui/dist, which ui.go embeds via //go:embed all:dist).
COPY --from=ui /ui/dist ./ui/dist
COPY --from=ui /ui/node_modules ./ui/node_modules
# No `go mod tidy` here: it let the image build mutate its own dependency set,
# so the shipped binary could be built against a graph nobody reviewed. The
# committed go.mod/go.sum are authoritative; CI enforces that they are tidy.
RUN PATH="${PATH}:/src/ui/node_modules/.bin" buf generate && \
    go run ./scripts/sync_assets.go && \
    go generate ./internal/ebpf/... && \
    go mod verify

# Static, CGO-free binary for the target platform. The Go toolchain
# auto-applies cmd/gateon/default.pgo when present (see `make pgo-profile`).
# -trimpath + -s -w shrink the binary. An empty TARGETOS/TARGETARCH (a builder
# that does not set them) builds for the build machine, as before.
ENV CGO_ENABLED=0
ARG TARGETOS TARGETARCH VERSION
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.Version=${VERSION}" -o /out/gateon ./cmd/gateon
# The data directory the runtime stage hands to the nonroot user. distroless
# has no shell to mkdir and chown with, so it is made here, already 0700, inside
# a parent the runtime stage copies the contents of (see there for why).
RUN mkdir -p -m 0700 /out/var-lib/gateon

# ---- Stage 3: runtime -------------------------------------------------------
FROM gcr.io/distroless/static-debian12:nonroot
# OCI metadata. The licenses label is the one that matters operationally:
# distroless carries no package manager and no /usr/share/doc, so an image
# scanner or SBOM consumer has nothing else to read a license from.
LABEL org.opencontainers.image.title="Gateon" \
      org.opencontainers.image.description="Ultra-Intelligent Defense Security Gateway" \
      org.opencontainers.image.source="https://github.com/gsoultan/gateon" \
      org.opencontainers.image.url="https://github.com/gsoultan/gateon" \
      org.opencontainers.image.documentation="https://github.com/gsoultan/gateon/blob/main/README.md" \
      org.opencontainers.image.vendor="Gembit Soultan Shirazi" \
      org.opencontainers.image.authors="Gembit Soultan Shirazi <gembit.soultan@gmail.com>" \
      org.opencontainers.image.licenses="MIT"
# Go 1.25+ derives GOMAXPROCS from the cgroup CPU quota automatically, so the
# gateway does not over-subscribe host cores under a CPU limit. Default to the
# balanced resource profile; override GATEON_PROFILE / GOMEMLIMIT at deploy time.
ENV GATEON_PROFILE=standard
# State lives on the data volume, /var/lib/gateon: the SQLite database, the
# trace store, the setup token -- and global.json, which first-run setup and
# every save of global settings write. It used to be /etc/gateon/global.json,
# which this image did not have and the Helm chart mounts read-only, so setup
# could not complete in either ("read-only file system"); see ADR 0049.
#
# /etc/gateon is where an operator mounts configuration: a global.json there
# seeds the one on the volume the first time the volume has none
# (GATEON_GLOBAL_CONFIG_SEED) and is not read again, and the route, service,
# entrypoint, middleware and TLS-option files seed a fresh database. Naming
# every path keeps a missing mount from silently resolving against "/".
#
# To keep managing global.json as a mounted file instead (read-only, from your
# own deployment tooling),
# set GLOBAL_CONFIG_FILE=/etc/gateon/global.json; the dashboard then cannot
# save global settings, and setup must have been done elsewhere.
ENV GATEON_DATA_DIR=/var/lib/gateon \
    GLOBAL_CONFIG_FILE=/var/lib/gateon/global.json \
    GATEON_GLOBAL_CONFIG_SEED=/etc/gateon/global.json \
    GATEON_CONFIG_DIR=/etc/gateon \
    ROUTES_FILE=/etc/gateon/routes.json \
    SERVICES_FILE=/etc/gateon/services.json \
    ENTRYPOINTS_FILE=/etc/gateon/entrypoints.json \
    MIDDLEWARES_FILE=/etc/gateon/middlewares.json \
    TLS_OPTIONS_FILE=/etc/gateon/tls_options.json
# Owned by nonroot (65532), mode 0700, so a named volume mounted here -- which
# starts as a copy of this directory -- is writable by the gateway and nobody
# else. Run with
#   docker run -v gateon-data:/var/lib/gateon -p 8080:8080 gateon
# or the state, global.json included, goes with the container.
#
# gateon is copied as an entry of its parent, not as the COPY's destination.
# COPY of a directory to a path creates that path itself, and whether --chmod
# reaches it depends on the BuildKit doing the build: Docker 29.8's does, the
# one `docker build` used on GitHub's ubuntu-latest runners did not, and the
# image came out 0755 there with --chmod=0700 on the line. A copied entry keeps its source mode under every
# BuildKit, and the builder made it 0700. /var/lib already exists in distroless
# and is not copied, so its owner and mode are untouched.
# packaging/image/Dockerfile does the same.
COPY --from=builder --chown=65532:65532 --chmod=0700 /out/var-lib/ /var/lib/
WORKDIR /var/lib/gateon
COPY --from=builder /out/gateon /usr/local/bin/gateon
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/gateon"]
