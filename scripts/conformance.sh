#!/usr/bin/env bash
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT
#
# conformance: run rust/gateon-conformance against a gateway (ADR 0120).
#
#   GATEON_CONFORMANCE_BINARY   the gateway to run; this tree's, when unset
#
# Every argument goes to the suite: --only <suite>, --bless.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

binary="${GATEON_CONFORMANCE_BINARY:-}"
if [ -z "$binary" ]; then
  binary="$root/rust/target/gateon-go"
  mkdir -p "$root/rust/target"
  go build -o "$binary" ./cmd/gateon
fi

exec cargo run --quiet --locked --release --manifest-path rust/Cargo.toml \
  -p gateon-conformance -- --binary "$binary" "$@"
