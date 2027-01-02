#!/usr/bin/env bash
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT
#
# Compiles the filter that runs inside the kernel, for the gateway to hold:
#
#   rust/gateon-kernel/build.sh           into rust/target/kernel/gateon-kernel
#   rust/gateon-kernel/build.sh clippy    holds it to the rules of the workspace
#
# One file serves every processor of the same byte order, which all those are
# that the gateway is built for. It needs the source of Rust's core library,
# which it has rustup fetch, and a linker, which it fetches itself; both stay.
set -euo pipefail
cd "$(dirname "$0")"

OUT="$(cd .. && pwd)/target/kernel"
VERSION=0.13.0
case "$(uname -sm)" in
"Linux x86_64") HOST=x86_64-unknown-linux-musl HASH=0e9b2b30f68898177f1cb6f0ecbfa909a82479473a49a0ef66529fd088e3e410 ;;
"Linux aarch64") HOST=aarch64-unknown-linux-musl HASH=248e25f5c6a7242b054bd8f705470abb7a5a79b2b7c07df347c5d7049b783452 ;;
"Darwin arm64") HOST=aarch64-apple-darwin HASH=a4882533f5d423f8397ba431256d1cef45a3e13dbfc359decafee3800ee90e55 ;;
"Darwin x86_64") HOST=x86_64-apple-darwin HASH=4f33e0aac922606522fe5e4a3a23a5ed8083c3af50a05108301315e50b995502 ;;
*) echo "there is no bpf-linker for $(uname -sm)" >&2 && exit 1 ;;
esac

sum() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

linker="$OUT/bpf-linker-$VERSION"
if [ ! -x "$linker/bpf-linker" ]; then
	new="$(mktemp -d)"
	trap 'rm -rf "$new"' EXIT
	curl -sSfL --retry 3 -o "$new/archive.tar.zst" \
		"https://github.com/aya-rs/bpf-linker/releases/download/v$VERSION/bpf-linker-$HOST.tar.zst"
	[ "$(sum "$new/archive.tar.zst")" = "$HASH" ] || { echo "bpf-linker $VERSION is not the one that was looked at" >&2 && exit 1; }
	zstd -dcq "$new/archive.tar.zst" | tar -x -C "$new" bpf-linker
	mkdir -p "$linker"
	mv "$new/bpf-linker" "$linker/bpf-linker"
fi

[ -d "$(rustc --print sysroot)/lib/rustlib/src/rust/library/core" ] || rustup component add rust-src

# What a release sets for the gateway itself is not for this.
unset CARGO CARGO_BUILD_TARGET CARGO_TARGET_DIR RUSTFLAGS RUSTC_WRAPPER CPATH
export PATH="$linker:$PATH"
# The core library for this target comes as source only, and compiling it, like
# the assembly in the program, is something that Rust has not promised to keep.
# The version of the compiler is pinned, so nothing changes under it.
export RUSTC_BOOTSTRAP=1
# Linux 5.4 and later know the second version of the instructions.
export CARGO_ENCODED_RUSTFLAGS=$'-Ctarget-cpu=v2\x1f--cfg=bpf_target_arch="x86_64"'
build=(--locked --release --target bpfel-unknown-none -Z build-std=core --target-dir "$OUT/build")

if [ "${1:-}" = clippy ]; then
	cargo fmt --check
	cargo clippy "${build[@]}" -- -D warnings
	exit
fi
cargo build "${build[@]}"
# Kept as it is when it is the same, so that the gateway is not built again.
cmp -s "$OUT/build/bpfel-unknown-none/release/gateon-kernel" "$OUT/gateon-kernel" ||
	cp "$OUT/build/bpfel-unknown-none/release/gateon-kernel" "$OUT/gateon-kernel"
