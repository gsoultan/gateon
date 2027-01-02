#!/usr/bin/env bash
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT
#
# Runs the filter of the Rust gateway in the kernel of this machine, and holds
# it to what it is for (ADR 0158). `cargo test` leaves these tests out, since
# they need the rights of root; this fails when it has them not.
#
# What the filter decides is tried with the two rights that the package gives
# the gateway and no others. The rest happens on a network card that leads to a
# second host, both made for it in network namespaces: no card of this machine
# is touched.
set -euo pipefail
cd "$(dirname "$0")/../rust"

test="$(cargo test --locked --release -p gateon --bin gateon --no-run --message-format=json |
	sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -n1)"
[ -x "$test" ] || { echo "there is no test program" >&2 && exit 1; }
as_root=()
[ "$(id -u)" = 0 ] || as_root=(sudo -n)

# Prints how many tests ran, and fails when one did or when there were none.
ran() {
	local name="$1" out
	shift
	out="$("$@" "$name" --ignored --test-threads 1)" || { echo "$out" && exit 1; }
	echo "$out" | sed -n 's/^test /  /p'
	echo "$out" | grep -q '^test result: ok\. [1-9]' || { echo "no test is called $name" >&2 && exit 1; }
}

work="$(mktemp -d)"
clean() {
	"${as_root[@]}" ip netns del gk-gate 2>/dev/null || true
	"${as_root[@]}" ip netns del gk-peer 2>/dev/null || true
	rm -rf "$work"
}
trap clean EXIT
# Somewhere that root can read without the right to read everything.
chmod 755 "$work"
install -m 755 "$test" "$work/gateon-test"

echo "what it decides, with CAP_BPF and CAP_NET_ADMIN alone:"
ran data::kernel::tests:: "${as_root[@]}" setpriv --bounding-set=-all,+bpf,+net_admin "$work/gateon-test"

"${as_root[@]}" sh -ec '
	ip netns add gk-gate
	ip netns add gk-peer
	ip link add gk0 netns gk-gate type veth peer name gk1 netns gk-peer
	ip -n gk-gate addr add 10.77.0.1/24 dev gk0
	ip -n gk-peer addr add 10.77.0.2/24 dev gk1
	ip -n gk-gate link set gk0 up
	ip -n gk-peer link set gk1 up
'
echo "on a network card:"
ran usecase::kernel_tests:: "${as_root[@]}" ip netns exec gk-gate "$work/gateon-test"
