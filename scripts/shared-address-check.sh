#!/usr/bin/env bash
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT
#
# Two gateways that share an address, and a client that asks at it (ADR 0161):
# one is killed, comes back, and ends in good order, and each time the client
# has to be answered again within seconds, by the other one. It fails without
# the rights of root.
#
# The three are hosts of their own, in network namespaces on a switch made for
# them: no card of this machine is touched. A kernel without IPv6 is an error,
# unless GATEON_CHECK_NO_IPV6=1 says that this is known.
set -euo pipefail
cd "$(dirname "$0")/../rust"

cargo build --locked -q -p gateon
gateon="$PWD/target/debug/gateon"
as_root=()
[ "$(id -u)" = 0 ] || as_root=(sudo -n)

kinds=(4 6)
if [ "${GATEON_CHECK_NO_IPV6:-}" = 1 ]; then
	kinds=(4)
	echo "IPv6 is left out, as GATEON_CHECK_NO_IPV6 asks"
elif [ ! -e /proc/sys/net/ipv6 ]; then
	echo "this kernel has no IPv6" >&2 && exit 1
fi
shared=([4]=10.78.0.100 [6]=fd00:78::100)

work="$(mktemp -d)"
hosts=(gs-lan gs-one gs-two gs-client)
clean() {
	for host in "${hosts[@]}"; do
		"${as_root[@]}" ip netns pids "$host" 2>/dev/null | xargs -r "${as_root[@]}" kill -9 || true
		"${as_root[@]}" ip netns del "$host" 2>/dev/null || true
	done
	"${as_root[@]}" rm -rf "$work"
}
trap clean EXIT
fail() {
	echo "$1" >&2
	tail -n 20 "$work"/*/log >&2 || true
	exit 1
}

"${as_root[@]}" sh -ec '
	ip netns add gs-lan
	ip -n gs-lan link add lan type bridge
	ip -n gs-lan link set lan up
	n=1
	for host in gs-one gs-two gs-client; do
		ip netns add "$host"
		ip link add eth0 netns "$host" type veth peer name "port$n" netns gs-lan
		ip -n gs-lan link set "port$n" master lan up
		ip -n "$host" addr add "10.78.0.1$n/24" dev eth0
		[ "$1" = 4 ] || ip -n "$host" addr add "fd00:78::1$n/64" dev eth0 nodad
		ip -n "$host" link set eth0 up
		ip -n "$host" link set lo up
		n=$((n + 1))
	done
' sh "${kinds: -1}"

# start <host> <priority>
start() {
	mkdir -p "$work/$1"
	cat >"$work/$1/global.json" <<-JSON
		{"ha": {"enabled": true, "interface": "eth0", "priority": $2, "virtual_router_id": 51, "advert_int": 1,
		 "virtual_ips": [$(printf '"%s", ' "${shared[@]:4:${#kinds[@]}}" | sed 's/, $//')], "auth_pass": "a password for this test"}}
	JSON
	"${as_root[@]}" ip netns exec "$1" env -i PATH="$PATH" GATEON_DATA_DIR="$work/$1" GATEON_CONFIG_DIR="$work/$1" \
		GATEON_MANAGEMENT_BIND=0.0.0.0 GATEON_MANAGEMENT_PORT=8080 "$gateon" >>"$work/$1/log" 2>&1 &
}
# The card of whoever the client finds at the address, and that of a host.
found() { "${as_root[@]}" ip -n gs-client neigh show "$1" | sed -n 's/.*lladdr \([^ ]*\).*/\1/p'; }
card() { "${as_root[@]}" ip netns exec "$1" cat /sys/class/net/eth0/address; }
asks() {
	local host="$2"
	[ "$1" = 4 ] || host="[$2]"
	"${as_root[@]}" ip netns exec gs-client curl -gsf -o /dev/null --max-time 0.3 "http://$host:8080/healthz"
}
has() { "${as_root[@]}" ip -n "$1" addr show dev eth0 | grep -q "10\.78\.0\.100/24"; }

# until <host> <seconds> <what>: the client is answered by that host.
until_by() {
	local from to kind address mac
	from="$(date +%s%N)" mac="$(card "$1")"
	for kind in "${kinds[@]}"; do
		address="${shared[$kind]}"
		until asks "$kind" "$address" && [ "$(found "$address")" = "$mac" ]; do
			[ $(($(date +%s%N) - from)) -lt $(($2 * 1000000000)) ] || fail "$3: $1 does not answer at $address in $2 s"
			sleep 0.05
		done
	done
	to="$(date +%s%N)"
	echo "  $3: answered by $1 after $(((to - from) / 1000000)) ms"
}

echo "two gateways and one address:"
start gs-one 150
start gs-two 100
until_by gs-one 15 "the first has more priority"
has gs-two && fail "both have the address"

"${as_root[@]}" ip netns pids gs-one | xargs "${as_root[@]}" kill -9
until_by gs-two 6 "the first is killed"
has gs-one && fail "the one that was killed still has the address"

start gs-one 150
until_by gs-one 15 "the first is back"
sleep 0.5
has gs-two && fail "both have the address"

"${as_root[@]}" ip netns pids gs-one | xargs "${as_root[@]}" kill -TERM
until_by gs-two 5 "the first ends in good order"
echo "none of them was asked in vain for long"
