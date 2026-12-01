#!/usr/bin/env bash
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT
#
# check-compat: hold this tree to the compatibility rule (ADR 0102).
#
# The rule is that the last release can be upgraded to this build and rolled
# back again: this build starts on the configuration and the database the last
# release wrote, and the last release starts again on what this build left.
# A self-upgrade rolls back by putting the old binary back, so a change that
# breaks the second half breaks every rollback after it ships.
#
# This downloads the last release's own tarball, checks it against that
# release's checksums.txt, and runs the specs in tests/e2e that start the two
# binaries as real processes on one state, on SQLite and on PostgreSQL.
#
# One of them has this tree's upgrade helper put the last release's binary
# back, as an operator asks for with `gateon upgrade --rollback` (ADR 0105),
# and waits for that binary to answer. Every gateway reads the helper's
# status at /var/lib/gateon-upgrade, so the spec needs that directory: this
# script creates it, with sudo when it has to, and removes it again. The spec
# refuses a directory that already holds a helper's record.
#
# Nothing here is allowed to skip. A spec that finds no previous binary or no
# PostgreSQL fails, because a gate that passes without running reports a rule
# it did not check.
#
#   GATEON_COMPAT_VERSION     the release to compare against (default: the latest shipped)
#   GATEON_COMPAT_PREVIOUS    a previous binary already on disk; skips the download
#   GATEON_TEST_POSTGRES_DSN  a PostgreSQL the specs may create databases in (required)
#
# "The latest shipped" is the newest v* tag whose release carries the linux
# tarball. A tag whose release has no binaries was never installable, so no
# gateway runs it and nothing can roll back to it. v1.3.9 is one: its release
# workflow failed before GoReleaser ran, and the empty release it left made
# every pull request's compat step fail on a 404 for a file that never
# existed. Such a tag is named on stderr when it is passed over, never silently.
#
#   check-compat.sh --resolve [REF]   print the latest shipped release (the
#                                     newest one merged into REF, when given)
#                                     and exit; release.yml uses it to pick the
#                                     release a new one rolls back to.
set -euo pipefail

repo="gsoultan/gateon"
root="$(cd "$(dirname "$0")/.." && pwd)"
arch="$(go env GOARCH)"

# latest_shipped [REF]: the newest stable v* tag (merged into REF, when given)
# whose release holds gateon_<version>_linux_<arch>.tar.gz. It reads tags from
# git rather than the API, so there is no quota to run out of, and gives up
# after a handful of tags: more than that in a row without binaries is a broken
# release process, which should fail loudly here rather than compare against
# something years old.
latest_shipped() {
  local merged=() tag code tries=0
  if [ -n "${1:-}" ]; then merged=(--merged "$1"); fi
  while read -r tag; do
    case "$tag" in *-*) continue ;; esac
    tries=$((tries + 1))
    if [ "$tries" -gt 5 ]; then break; fi
    # Not followed: the redirect lands on a URL signed for GET, which refuses
    # a HEAD, so the asset's existence is the redirect itself.
    code="$(curl -sS -I -o /dev/null -w '%{http_code}' "https://github.com/$repo/releases/download/$tag/gateon_${tag#v}_linux_${arch}.tar.gz" || true)"
    case "$code" in
      302) echo "$tag"; return 0 ;;
      404) ;;
      # Anything else is GitHub or the network failing, not an answer about
      # the release, and must not quietly move the comparison to an older one.
      *) echo "check-compat: asking for $tag's tarball returned HTTP $code" >&2; return 1 ;;
    esac
    echo "check-compat: $tag has no gateon_${tag#v}_linux_${arch}.tar.gz on its release, so no gateway can run it; passing over it" >&2
  done < <(git -C "$root" tag --list 'v*' --sort=-v:refname ${merged[@]+"${merged[@]}"})
  echo "check-compat: found no release with a linux_${arch} tarball among the newest tags${1:+ merged into $1}" >&2
  return 1
}

if [ "${1:-}" = "--resolve" ]; then
  latest_shipped "${2:-}"
  exit
fi

if [ "$(go env GOOS)" != "linux" ]; then
  echo "check-compat: releases are built for linux; run this on linux, or set GATEON_COMPAT_PREVIOUS to a binary for this machine" >&2
  [ -n "${GATEON_COMPAT_PREVIOUS:-}" ] || exit 1
fi

if [ -z "${GATEON_TEST_POSTGRES_DSN:-}" ]; then
  echo "check-compat: GATEON_TEST_POSTGRES_DSN is not set, so PostgreSQL would go unchecked." >&2
  echo "              \`make dev\` starts one; CI uses postgres://gateon:gateon@localhost:5432/gateon_test?sslmode=disable" >&2
  exit 1
fi

work="$(mktemp -d)"
state=/var/lib/gateon-upgrade
made_state=
cleanup() {
  rm -rf "$work"
  if [ -n "$made_state" ]; then
    rmdir "$state" 2>/dev/null || sudo -n rmdir "$state" 2>/dev/null || true
  fi
}
trap cleanup EXIT

if [ ! -e "$state" ]; then
  if ! mkdir "$state" 2>/dev/null && ! sudo -n install -d -o "$(id -u)" -g "$(id -g)" -m 0755 "$state"; then
    echo "check-compat: $state does not exist and could not be created, so the rollback would go unchecked." >&2
    echo "              Create it and give it to this account: sudo install -d -o \$(id -u) $state" >&2
    exit 1
  fi
  made_state=1
fi

previous="${GATEON_COMPAT_PREVIOUS:-}"
if [ -z "$previous" ]; then
  tag="${GATEON_COMPAT_VERSION:-}"
  if [ -z "$tag" ]; then
    tag="$(latest_shipped)"
  fi
  version="${tag#v}"
  tarball="gateon_${version}_linux_${arch}.tar.gz"
  base="https://github.com/$repo/releases/download/$tag"
  echo "check-compat: comparing against $tag ($tarball)"
  curl -sSfL -o "$work/$tarball" "$base/$tarball"
  curl -sSfL -o "$work/checksums.txt" "$base/checksums.txt"
  if ! (cd "$work" && grep " $tarball\$" checksums.txt | sha256sum -c - >/dev/null); then
    echo "check-compat: $tarball does not match $tag's checksums.txt" >&2
    exit 1
  fi
  mkdir "$work/release"
  tar -xzf "$work/$tarball" -C "$work/release"
  previous="$(find "$work/release" -type f -name gateon | head -n 1)"
  if [ -z "$previous" ]; then
    echo "check-compat: $tarball holds no gateon binary" >&2
    exit 1
  fi
fi

if [ ! -x "$previous" ]; then
  echo "check-compat: $previous is not an executable file" >&2
  exit 1
fi

cd "$root"
GATEON_COMPAT_PREVIOUS="$previous" GATEON_COMPAT_REQUIRED=1 \
  go test -count=1 -timeout 15m \
  -run 'TestTheLastReleaseUpgradesToThisBuildAndBack|TestAnUpgradeFromTheLastReleaseRollsBackOnRequest|TestARestartIntoThisBuildRefusesNoConnection|TestARestartOfThisBuildLosesNoRequest' \
  ./tests/e2e/
