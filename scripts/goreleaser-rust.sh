#!/usr/bin/env bash
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT
#
# Builds the archives and packages of the Rust gateway: .goreleaser.yaml with
# the keys of rust/goreleaser.yaml in it. Nothing is published, and what it
# signs is signed with a key that is thrown away.
#
#   scripts/goreleaser-rust.sh                 both architectures, into dist/
#   scripts/goreleaser-rust.sh --config        the configuration it would use
#
# It needs zstd, goreleaser, syft, cargo-auditable, cargo-zigbuild with zig
# (rust/zig.txt), and a built dashboard (ui/dist).
set -euo pipefail
cd "$(dirname "$0")/.."

# Prints .goreleaser.yaml without the top-level keys that the other file has.
merged() {
	awk '
		FNR == NR { if (/^[a-z]+:/) { mine[$1] = 1 } next }
		/^[a-z]+:/ { off = ($1 in mine) }
		!off
	' rust/goreleaser.yaml .goreleaser.yaml
	cat rust/goreleaser.yaml
}

if [ "${1:-}" = "--config" ]; then
	merged
	exit 0
fi

# A release without a dashboard would only say so to whoever opens it.
[ -f ui/dist/index.html ] || {
	echo "ui/dist is not built: (cd ui && bun run build)" >&2
	exit 1
}

# The headers that the eBPF program is compiled with are not those of musl.
unset CPATH

rust/gateon-kernel/build.sh

config="$(mktemp --suffix=.yaml)"
trap 'rm -f "$config"' EXIT
merged >"$config"
GATEON_RELEASE_SIGN_EPHEMERAL=1 goreleaser release --config "$config" --snapshot --clean --skip=publish "$@"
