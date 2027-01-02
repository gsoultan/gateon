#!/usr/bin/env bash
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT
#
# Installs the packages in a directory on hosts with a running systemd, which
# are containers here, and sees that what they promise is so: the gateway
# starts as its own user with what the unit allows it, nobody is refused while
# it restarts, it goes on after a crash and after the package is installed
# again, and what it has learnt stays when the package goes.
#
#   scripts/packages-check.sh dist
#
# It needs docker, and containers that may be privileged.
set -euo pipefail
cd "$(dirname "$0")/.."

DIST="$(cd "${1:?usage: packages-check.sh DIRECTORY}" && pwd)"
ARCH="$(docker version --format '{{.Server.Arch}}')"
BOX="gateon-packages-$$"
trap 'docker rm -f "$BOX" >/dev/null 2>&1 || true' EXIT

die() {
	echo "::error::$*" >&2
	docker exec "$BOX" sh -c 'systemctl status gateon --no-pager; journalctl -u gateon -u gateon-upgrade --no-pager | tail -40' >&2 || true
	exit 1
}
inside() { docker exec "$BOX" "$@"; }
is() { [ "$2" = "$3" ] || die "$1: it is '$2', not '$3'"; }

# The one file of a kind, for this machine.
package() {
	local found=()
	shopt -s nullglob
	found=("$DIST"/gateon_*_linux_"$ARCH"."$1")
	shopt -u nullglob
	[ "${#found[@]}" -eq 1 ] || die "there are ${#found[@]} .$1 files for $ARCH in $DIST, not one"
	echo "${found[0]}"
}

answers() {
	local i
	for i in $(seq 1 60); do
		inside curl -fsS -o /dev/null --max-time 2 http://127.0.0.1:8080/healthz 2>/dev/null && return
		sleep 0.5
	done
	die "the gateway does not answer after $1"
}

main_pid() { inside systemctl show gateon -p MainPID --value; }

# Asks all the time while the gateway restarts. A refused connection is one
# that a client would see.
restarts() {
	local before refused
	before="$(main_pid)"
	inside sh -c '
		(until [ -e /tmp/stop ]; do curl -s -o /dev/null --max-time 10 http://127.0.0.1:8080/healthz || echo $?; done > /tmp/said) &
		asking=$!
		systemctl restart gateon; systemctl restart gateon; sleep 1
		touch /tmp/stop; wait $asking; rm /tmp/stop' || die "it does not restart"
	[ "$(main_pid)" != "$before" ] || die "it did not restart"
	# 7 is what curl says when it was refused.
	refused="$(inside sh -c 'grep -cx 7 /tmp/said || true')"
	is "how many clients were refused while it restarted" "$refused" 0
}

check() {
	local kind="$1" image="$2" install="$3" remove="$4" file version
	file="$(package "$kind")"
	version="$(basename "$file")"
	version="${version#gateon_}"
	version="${version%_linux_*}"
	echo "$kind on $image: $(basename "$file")"
	docker run -d --name "$BOX" --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp -v "$DIST:/dist:ro" "$image" >/dev/null
	# It is there before its manager can be asked.
	timeout 60 sh -c "until docker exec $BOX systemctl is-system-running 2>/dev/null | grep -E 'running|degraded' >/dev/null; do sleep 0.5; done" ||
		die "systemd does not start"

	# shellcheck disable=SC2086 # the command is words
	inside $install "/dist/$(basename "$file")" >/dev/null || die "it cannot be installed"
	answers "it was installed"
	is "its version" "$(inside gateon version)" "$version"
	is "its user" "$(inside stat -c %U "/proc/$(main_pid)")" gateon
	is "the directory of its settings" "$(inside stat -c '%a %U' /etc/gateon)" "750 gateon"
	is "the directory of its data" "$(inside stat -c '%a %U' /var/lib/gateon)" "700 gateon"
	is "whether it starts with the host" "$(inside systemctl is-enabled gateon)" enabled
	is "whether upgrades are watched for" "$(inside systemctl is-active gateon-upgrade.path)" active
	[ "$(inside systemctl show gateon -p NFileDescriptorStore --value)" -gt 0 ] || die "systemd keeps none of its sockets"
	echo "  it runs as its own user, and systemd keeps its sockets"

	restarts
	echo "  nobody is refused while it restarts"
	inside kill -KILL "$(main_pid)"
	answers "it was killed"
	echo "  it comes back after a crash"

	inside touch /var/lib/gateon/kept
	# shellcheck disable=SC2086
	inside $install "/dist/$(basename "$file")" >/dev/null || die "it cannot be installed again"
	answers "it was installed again"
	# shellcheck disable=SC2086
	inside $remove gateon >/dev/null 2>&1 || die "it cannot be removed"
	! inside systemctl is-active --quiet gateon || die "it runs after it was removed"
	inside test -e /var/lib/gateon/kept || die "its data went with the package"
	echo "  its data stays when the package goes"
	docker rm -f "$BOX" >/dev/null
}

docker build -q -t gateon-packages-deb - >/dev/null <<'DOCKERFILE'
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends systemd dbus curl && rm -rf /var/lib/apt/lists/*
CMD ["/lib/systemd/systemd"]
DOCKERFILE
check deb gateon-packages-deb "dpkg -i" "dpkg -r"
check rpm almalinux/9-init "rpm -U --replacepkgs" "rpm -e"
echo "packages ok"
