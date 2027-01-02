#!/usr/bin/env bash
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT
#
# Guards the invariants that carry no compile-time protection. The first two
# were violated in shipped code and both failed silently: the gateway served the
# management API unauthenticated, and the dashboard stored an administrator
# token where any script could read it. Neither the compiler, go vet,
# golangci-lint nor tsc objects to any of these.
#
# Run locally with `make check-invariants`; CI runs it on every push.

set -euo pipefail

cd "$(dirname "$0")/.."

fail=0

note() { printf '\n\033[1m%s\033[0m\n' "$1"; }
err() {
	printf '::error::%s\n' "$1"
	fail=1
}

# Drop grep hits whose match sits in a comment, so prose describing a pattern
# does not trip the check on the pattern itself. Filters the annotated output
# rather than the source, to keep reported line numbers pointing at the file.
drop_comment_hits() { grep -vE '^[^:]+:[0-9]+:[[:space:]]*(//|\*|/\*)' || true; }

# ---------------------------------------------------------------------------
# 1. An auth.Service must never be compared against nil.
#
# Server.AuthManager and the Auth field on BaseHandlerDeps/ApiService/handlers
# .Deps are all *auth.Holder, which is never nil but is unusable until Setup
# has installed a real Manager. `x == nil` is therefore false at exactly the
# moment authentication is unavailable, and a guard written that way lets the
# request through. auth.Available(x) is the only correct test.
#
# Proto config fields (gc.Auth, conf.Auth) are a different type and are fine, so
# this matches the specific identifiers that hold a service.
#
# One trap worth knowing about: auth.Available answers "can this authenticate
# *right now*", which is a request-time question. Do not use it to decide at
# construction time whether to build an authenticating handler — on a first run
# the answer is no, the handler never gets built, and the gateway then refuses
# forever instead of picking up the service Setup installs. If a constructor
# needs to tolerate a not-yet-available service, make the callee deny on a nil
# verifier (see middleware/auth.PasetoAuth) and build unconditionally.
# ---------------------------------------------------------------------------
note "1/13  auth.Service nil-comparisons"
auth_hits=$( (find internal pkg cmd -name '*.go' -not -name '*_test.go' -print0 |
	xargs -0 grep -nE '(\.AuthManager|deps\.Auth|s\.Auth|svc\.Auth)[[:space:]]*[!=]=[[:space:]]*nil' 2>/dev/null |
	drop_comment_hits) || true)

if [ -n "$auth_hits" ]; then
	err "an auth.Service is compared against nil; use auth.Available(svc) instead"
	printf '%s\n' "$auth_hits"
	printf '  A Holder is never nil. Comparing it to nil reports "auth is present"\n'
	printf '  while it is empty, which is how the first-run bypass worked.\n'
else
	echo "  ok - no auth.Service nil-comparisons"
fi

# ---------------------------------------------------------------------------
# 2. The session token must never reach web storage.
#
# The dashboard renders traffic captured from hostile clients, so a single
# stored-XSS bug plus a readable token equals administrator compromise. The
# token lives only in the HttpOnly gateon_session cookie.
# ---------------------------------------------------------------------------
note "2/13  session token in web storage"
storage_hits=$( (grep -rnE '(localStorage|sessionStorage)\.(setItem|getItem)' ui/src \
	--include='*.ts' --include='*.tsx' 2>/dev/null |
	grep -viE 'token|jwt|paseto|bearer|credential|gateon-auth') || true)
token_hits=$( (grep -rnE '(localStorage|sessionStorage)[^;]*\b(token|jwt|paseto|bearer)\b' ui/src \
	--include='*.ts' --include='*.tsx' 2>/dev/null | drop_comment_hits) || true)

if [ -n "$token_hits" ]; then
	err "a session token is read from or written to web storage"
	printf '%s\n' "$token_hits"
	printf '  Use the HttpOnly gateon_session cookie; see ui/src/store/useAuthStore.ts.\n'
else
	echo "  ok - no token in web storage"
fi
if [ -n "$storage_hits" ]; then
	printf '  (non-credential web storage use, allowed:)\n%s\n' "$storage_hits"
fi

# The auth store must keep excluding the token from what it persists.
if ! grep -q 'partialize' ui/src/store/useAuthStore.ts; then
	err "ui/src/store/useAuthStore.ts no longer calls partialize"
	printf '  Without it, zustand persists the whole state - including the token.\n'
elif grep -A 2 'partialize' ui/src/store/useAuthStore.ts | grep -q 'token'; then
	err "useAuthStore partialize includes the token"
	printf '  Persist the user for shell rendering; never the credential.\n'
else
	echo "  ok - useAuthStore persists user only"
fi

# ---------------------------------------------------------------------------
# 3. Tests must not build into the checkout.
#
# Four e2e tests built gateon_<TestName> and mock_backend_<TestName> into the
# repository root. Besides leaving artifacts behind, a subtest name contains a
# '/', which made the -o path invalid and produced a build that "succeeded"
# and then failed at exec with a confusing error.
# ---------------------------------------------------------------------------
note "3/13  tests building into the repository root"
root_builds=$( (grep -rnE '"go",[[:space:]]*"build",[[:space:]]*"-o",[[:space:]]*[a-zA-Z]' tests/ --include='*.go' 2>/dev/null |
	grep -vE 'filepath\.Join\((env\.Dir|tmpDir|t\.TempDir)') || true)
# Re-check the argument actually resolves under a temp dir.
suspicious=""
while IFS= read -r line; do
	[ -z "$line" ] && continue
	file=${line%%:*}
	var=$(printf '%s' "$line" | sed -nE 's/.*"-o",[[:space:]]*([a-zA-Z_][a-zA-Z0-9_]*).*/\1/p')
	[ -z "$var" ] && continue
	if grep -qE "${var}[[:space:]]*:?=[[:space:]]*filepath\.Join\((env\.Dir|tmpDir)" "$file"; then
		continue
	fi
	suspicious+=$(printf '\n  %s' "$line")
done <<<"$root_builds"

if [ -n "$suspicious" ]; then
	err "a test builds a binary outside t.TempDir()"
	printf '%s\n' "$suspicious"
	printf '  Build into env.Dir (backed by t.TempDir()), which is cleaned up for you.\n'
else
	echo "  ok - all test builds target a temp dir"
fi

# ---------------------------------------------------------------------------
# 4. Every source file declares its license.
#
# LICENSE at the repository root does not travel with a file. The moment one is
# vendored into another module, copied into a container layer, lifted into a
# gist or pasted into an issue, the only license statement that survives is the
# one in the file. Ambiguity there is resolved in the reader's favour, not ours.
#
# golangci-lint's goheader enforces this for Go and gives the better error, but
# CI does not run golangci-lint — only this script — so Go is re-checked here
# rather than relying on a gate that never fires. Nothing at all enforces it for
# .proto or for TypeScript (the dashboard, the e2e suite, the build config), and
# those are exactly the files someone adds without thinking about licensing.
#
# Generated output is exempt: protoc-gen-go, protoc-gen-connect-go and
# protoc-gen-es all copy the leading comment out of the .proto, so fixing the
# .proto fixes the generated file on the next `make proto`. storm's output
# under internal/db/gen is exempt too, but only while it says it is storm's
# (ADR 0111): storm writes no header, the models it is generated from carry
# one, and `make check-storm` fails any edit to it. A hand-written file put in
# that directory has no such line and is checked like any other.
# ---------------------------------------------------------------------------
note "4/13  SPDX license header on every source file"
SPDX_LINE='SPDX-License-Identifier: MIT'
missing_spdx=""
while IFS= read -r f; do
	[ -f "$f" ] || continue
	case "$f" in
	# protoc-gen-es output; the header comes from the .proto.
	ui/src/services/gen/*) continue ;;
	internal/db/gen/*.gen.go)
		head -1 "$f" | grep -qE '^// Code generated by storm v[0-9.]+\. DO NOT EDIT\.$' && continue
		;;
	# Agent/editor tooling checked into the repo, not Gateon source.
	.agents/* | .claude/* | .cursor/* | .gemini/* | .kiro/* | .junie/*) continue ;;
	esac
	if ! head -6 "$f" | grep -qF "$SPDX_LINE"; then
		missing_spdx+=$(printf '\n  %s' "$f")
	fi
done < <(git ls-files '*.go' '*.proto' '*.ts' '*.tsx' '*.rs' 2>/dev/null)

if [ -n "$missing_spdx" ]; then
	err "a source file is missing the SPDX license header"
	printf '%s\n' "$missing_spdx"
	printf '  Add these two lines at the very top of the file:\n'
	printf '    // Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.\n'
	printf '    // %s\n' "$SPDX_LINE"
else
	echo "  ok - every Go, proto, TypeScript and Rust source carries the SPDX header"
fi

# ---------------------------------------------------------------------------
# 5. The management auth chain must never enable DryRun.
#
# AuthBaseConfig.HandleFailure with DryRun set calls next.ServeHTTP on an
# authentication *failure*, without claims on the context. Downstream
# authorization — handlers.RequirePermission and server.authorizeProcedure —
# both read "no claims" as "PasetoAuth never ran, auth is disabled for this
# deployment" and allow the call. So on the management plane DryRun does not
# mean "log the failure and continue unauthenticated"; it means "log the
# failure and continue with full permissions", on all three transports at once.
#
# That overload is deliberate everywhere else: DryRun exists so an operator can
# roll auth out across proxied routes without breaking traffic, and it is set
# only from route middleware config (auth_factory.go, cfg["dry_run"]). Nothing
# reachable by configuration can turn it on for the management API — it would
# take an edit to base_handler.go, which is exactly the kind of one-line change
# that reads as harmless and is not.
#
# The durable fix is to stop overloading nil claims, so an attempted-and-failed
# authentication is distinguishable from no authentication at all. Until then
# this check holds the line. See doc/adr/0006-transport-neutral-authorization.md.
# ---------------------------------------------------------------------------
note "5/13  DryRun on the management auth chain"
dryrun_hits=$( (find internal/server -name '*.go' -not -name '*_test.go' -print0 |
	xargs -0 grep -nE 'DryRun' 2>/dev/null |
	drop_comment_hits) || true)

if [ -n "$dryrun_hits" ]; then
	err "the management auth chain references DryRun"
	printf '%s\n' "$dryrun_hits"
	printf '  DryRun continues past an auth failure with no claims, and both\n'
	printf '  RequirePermission and authorizeProcedure read absent claims as\n'
	printf '  "auth disabled" and allow. On this chain it grants full access.\n'
else
	echo "  ok - the management auth chain does not enable DryRun"
fi

# ---------------------------------------------------------------------------
# 6. Middleware config keys the dashboard writes must be keys Go reads.
#
# A route's middleware config is a map<string,string> passed through verbatim:
# the dashboard writes a key, Go looks one up, and nothing anywhere checks that
# they are the same string. They were not. The editors wrote camelCase
# ("stsSeconds", "allowedOrigins", "clientSecret") while every reader looked up
# snake_case, so 73 settings silently did nothing — and worse than nothing,
# because the editor also *read* the wrong key, so a value already set by a
# server-side template rendered as blank and saving the form left the real value
# in force while the UI showed the new one.
#
# That is the failure mode this check exists for: a rate limit, a CORS origin
# list or an auth secret that the dashboard displays and the gateway does not
# enforce. No compiler sees it, because both sides are string literals in
# different languages.
#
# This check only matches spellings. Whether a key that IS read does anything is
# asked by `go run ./scripts/checkconfig`: a key read into a struct field nothing
# consults fails its dead-sink check, and a key with no row in the effect
# registry (internal/middleware/dashboard_key_effects_test.go, which flips the
# key and requires a different response) fails its effects check (ADR 0048).
# A mention is not a use; T38 was this check passing over five inert switches.
#
# Keys are collected from updateConfig("k", ...) and toggle("k", ...) across
# line breaks -- the line-by-line grep this used to be missed every key written
# through toggle() (the WAF categories) or on the line after the call.
# ---------------------------------------------------------------------------
note "6/13  Dashboard middleware config keys match the Go readers"
mw_editors="ui/src/components/MiddlewareConfig"
if [ -d "$mw_editors" ]; then
	go_keys=$( {
		grep -rhoE '\["[A-Za-z0-9_]+"\]' internal/middleware/ 2>/dev/null | tr -d '["]'
		grep -rhoE '\.Get\("[a-z0-9_]+"' internal/middleware/ 2>/dev/null | sed -E 's/.*"([a-z0-9_]+)"/\1/'
	} | sort -u)
	ui_keys=$(find "$mw_editors" -name '*.tsx' ! -name '*.test.tsx' -exec cat {} + |
		perl -0777 -ne 'while (/\b(?:updateConfig|toggle)\(\s*"([A-Za-z0-9_]+)"/g) { print "$1\n" }' |
		sort -u)

	# Only camelCase keys are reported: a key with no Go reader at all may
	# legitimately belong to a middleware whose parser this grep cannot see,
	# but a camelCase key whose snake_case form *is* read is unambiguously the
	# bug above.
	orphans=""
	for k in $ui_keys; do
		case "$k" in
		*[A-Z]*)
			snake=$(printf '%s' "$k" | sed -E 's/([a-z0-9])([A-Z])/\1_\2/g' | tr 'A-Z' 'a-z')
			if printf '%s\n' "$go_keys" | grep -qx "$snake"; then
				orphans="$orphans  $k -> Go reads $snake\n"
			fi
			;;
		esac
	done

	if [ -n "$orphans" ]; then
		err "the dashboard writes middleware config keys nothing reads"
		printf "$orphans"
		printf '  The gateway will keep using whatever was there before, while the\n'
		printf '  dashboard shows the new value. Use the snake_case key.\n'
	else
		echo "  ok - every dashboard middleware key has a matching Go reader"
	fi
else
	echo "  ok - no middleware editors present"
fi

# ---------------------------------------------------------------------------
# 7. No compiled executable is tracked in git.
#
# `go build ./scripts/checkcoverage` writes ./checkcoverage into the repo root,
# named after the package rather than anywhere obviously temporary, and a
# `git add -A` commits it without comment. That is not hypothetical: a 2.9 MB
# Mach-O binary called checkcoverage rode onto main in the very commit that
# added the coverage ratchet, and sat there unnoticed. A second one nearly
# shipped the same way with this check's own tooling.
#
# The existing test-hygiene rule does not cover it. That one governs what
# `go test` leaves behind; this arrives from `go build`, which no amount of
# t.TempDir() discipline prevents. .gitignore covers the binaries we can name
# in advance, and this covers the ones we cannot: a new script, a new cmd, or
# anyone's `go build ./...` on a machine where that writes to the tree.
#
# Matched by content rather than by name, because the name is the part that
# keeps changing. Executable *scripts* are text and do not match.
# ---------------------------------------------------------------------------
note "7/13  No compiled binaries tracked in git"
if ! command -v file >/dev/null 2>&1; then
	# Without file(1) the pipeline below returns nothing and the check would
	# report "ok" while inspecting exactly zero bytes. A gate that passes
	# because its tooling is absent is the failure this whole file exists to
	# prevent, so say so instead.
	err "file(1) is not installed, so this check cannot run"
	printf '  Install it (apt-get install file / brew install file) or this\n'
	printf '  invariant silently passes without inspecting anything.\n'
else
tracked_binaries=$(git ls-files -z |
	xargs -0 file --mime-type 2>/dev/null |
	grep -E 'application/x-(mach-binary|executable|sharedlib|pie-executable)' |
	cut -d: -f1 || true)
if [ -n "$tracked_binaries" ]; then
	err "compiled executables are tracked in git"
	printf '%s\n' "$tracked_binaries" | while read -r b; do
		[ -n "$b" ] && printf '  %s (%s)\n' "$b" "$(du -h "$b" 2>/dev/null | cut -f1)"
	done
	printf '  Remove with `git rm --cached <file>` and add it to .gitignore.\n'
	printf '  `go build ./path/to/pkg` writes a binary named after the package\n'
	printf '  into the working directory; `go build -o` takes a destination.\n'
else
	echo "  ok - no compiled executables under version control"
fi
# 8. A reputation score may only be read under a network-scoped identity.
#
# JA4+ is built from the TLS stack and the shape of the HTTP headers and reads no
# address, connection or credential, so it identifies a *browser configuration*
# and not a client. Every stock-Chrome user of one version and language shares
# one fingerprint.
#
# The reputation blocker is attached to every route unconditionally and refuses
# with 403 below a score of 2.0, so while it keyed on the bare fingerprint a
# single patient attacker on an unmodified browser could drive that shared score
# to zero and lock out every other user of that browser, everywhere -- with no
# volume and nothing unusual about the traffic. repid.For pairs the client's
# class with its network, so a refusal reaches one kind of client on one network
# instead of one browser everywhere. The class is the part of the fingerprint a
# client cannot vary per request -- the JA4, or JA4H without its method, cookie
# and referer bits (ADR 0024) -- and repid.For cuts it itself, which is one more
# reason nothing outside internal/telemetry should hold the raw fingerprint.
#
# Nothing in the type system distinguishes the two strings: both are a string,
# and passing the wrong one compiles, runs, and silently restores the old blast
# radius. Hence a grep. GetIPFingerprint is still the right call for telemetry,
# correlation and display -- this only constrains what a *score* is looked up by.
# ---------------------------------------------------------------------------
# internal/api/security_threat_detector.go is exempt, deliberately. It reads by
# raw IP, and it only ever *relaxes*: a high score discounts an already-computed
# threat score so that busy offices and known proxies are not flagged for minor
# oddities. The lookup finds only the scores of threats recorded without a
# fingerprint (repid.For returns the address when the fingerprint is empty); a
# fingerprinted client's score is under its scoped identity, so a client the
# blocker refuses can still get the full discount. That is an open defect in the
# detector (ADR 0024 lists it), not a reason to widen this exemption.
#
# PerFingerprint and PerJA4H are exempt too. They are rate-limit key functions an
# operator selects by name, so grouping every client of one browser into a shared
# bucket is a choice that was made rather than a default nobody saw. The footgun
# is real and it is theirs to point.
#
# Worth knowing separately: that call reads GetReputation's neutral 100 for an
# unrecorded client, so "I have never seen you" grants the full discount, same as
# "you have behaved perfectly". Tightening it would halve the detector's
# effective threshold for every unknown client and re-tune detection on every
# install, so it is not being changed as a side effect of this work.
fi
note "8/13  reputation reads use a network-scoped identity"
# Checked by where the *class identity* is produced, not by what a variable is
# called. An earlier version of this check allow-listed calls whose argument was
# named repID, which a negative test defeated immediately: renaming the producer
# while keeping the variable name sailed straight through. A grep cannot follow
# dataflow, so it has to constrain something it can actually see -- here, that
# the two functions returning a bare JA4+ class do not escape the package that
# composes them into a scoped identity.
rep_hits=$( (find internal pkg cmd -name '*.go' -not -name '*_test.go' -print0 |
	xargs -0 grep -nE 'telemetry\.(GetIPFingerprint|GetFingerprintHash)\(' 2>/dev/null |
	drop_comment_hits |
	grep -vE '^internal/telemetry/') || true)

if [ -n "$rep_hits" ]; then
	err "a bare browser-class fingerprint escaped internal/telemetry"
	printf '%s\n' "$rep_hits"
	printf '  Use telemetry.GetReputationID(r) (request path) or\n'
	printf '  repid.For(fingerprint, sourceIP) (recording path), from\n'
	printf '  github.com/gsoultan/gateon/internal/telemetry/repid.\n'
	printf '  JA4+ names a browser build, not a client: every stock-Chrome user of\n'
	printf '  one version and language shares it, so anything that refuses,\n'
	printf '  throttles or challenges on it hits all of them at once.\n'
else
	echo "  ok - the browser-class identity stays inside internal/telemetry"
fi

note "9/13 handlers resolve the caller in one place"
# The management plane makes some authorization decisions itself rather than
# through RequirePermission -- "admin or self" on the password change, "self
# only" on 2FA setup. Those were written as:
#
#   if claims, ok := v.(*auth.Claims); ok && claims != nil { ...check... }
#
# which skips its own check when the assertion fails and continues to the
# privileged operation. RequirePermission, in the same file, denies on exactly
# that condition. The two disagreed, and the fail-open half was on the password
# change and the endpoint that returns another account's TOTP secret.
#
# It was latent: the management plane authenticates with Paseto, whose verifier
# returns *auth.Claims. But there is one context key -- middleware.UserContextKey
# aliases auth.UserContextKey -- and one writer, InjectContext(ctx, claims any),
# which stores whatever it is handed; the JWT middleware hands it jwt.MapClaims.
#
# Checked by constraining where the caller is *read*, not by trying to recognise
# a safe assertion. rbac.go owns the key; callerClaims and auditUser are the way
# in. A handler that cannot reach the raw value cannot mis-assert it.
# internal/api is covered too, and was added after the grep above missed a live
# instance of the very bug it describes: ChangePassword there read the key with
# a discarded ok and tested `claims != nil && ...`, so a claims value that could
# not be asserted skipped the self-or-admin check and changed any account's
# password -- while requireAdmin in the same file denied on that condition. The
# two planes make the same authorization decisions, so they need the same rule;
# service.go owns the key here, as rbac.go does for handlers.
claims_hits=$( (find internal/server/handlers internal/api -name '*.go' -not -name '*_test.go' -print0 |
	xargs -0 grep -n 'middleware\.UserContextKey' 2>/dev/null |
	drop_comment_hits |
	grep -vE '^internal/server/handlers/rbac\.go:' |
	grep -vE '^internal/api/service\.go:') || true)

if [ -n "$claims_hits" ]; then
	err "a handler read middleware.UserContextKey directly"
	printf '%s\n' "$claims_hits"
	printf '  Use callerClaims for an authorization decision, or auditUser(r) for\n'
	printf '  an audit entry: rbac.go owns this key for handlers, service.go for\n'
	printf '  internal/api.\n'
	printf '  A direct read invites `if claims, ok := v.(*auth.Claims); ok {...}`,\n'
	printf '  which silently skips the check it guards when the value is not the\n'
	printf '  type expected -- and continues to the privileged operation.\n'
else
	echo "  ok - handlers go through callerClaims/auditUser, not the raw key"
fi

note "10/13 threat severities use the vocabulary consumers read"
# Every consumer of a SecurityThreat compares severity in lower case:
# severityRank in internal/api lower-cases before it switches, the SIEM
# formatter maps anything it does not recognise to informational, and the
# dashboard's critical-or-high tile counts exact matches. So a middleware that
# writes "HIGH" produces a threat that ranks below "low" and is counted by
# nothing -- a refusal that happened and that no part of the product can see.
#
# This has now been found three separate times: the reputation blocker, then
# the three recognition middlewares, then deception, pow and tls_binding. Each
# was a live defect for months and each was silent, because a severity nothing
# recognises produces no error anywhere. The constants live in
# internal/middleware/kind; the check is that nobody writes the literal.
sev_hits=$( (find internal cmd pkg -name '*.go' -not -name '*_test.go' -print0 |
	xargs -0 grep -nE '"(CRITICAL|HIGH|MEDIUM|LOW)"' 2>/dev/null |
	drop_comment_hits) || true)

if [ -n "$sev_hits" ]; then
	err "an upper-case severity literal reached a threat record"
	printf '%s\n' "$sev_hits"
	printf '  Use kind.SeverityCritical / SeverityHigh / SeverityMedium /\n'
	printf '  SeverityLow. Consumers compare lower-case, so an upper-case\n'
	printf '  severity ranks below "low" and the dashboard never counts it.\n'
	printf '  Nothing errors; the refusal simply becomes invisible.\n'
else
	echo "  ok - severities come from kind, not from an upper-case literal"
fi

note "11/13 threat actions use the vocabulary consumers read"
# Same reasoning as the severity check above, one field over. ActionTaken
# decides whether a refusal counts as mitigated: isMitigatingAction and the
# dashboard's tile both compare against "blocked", "challenged" and "shunned"
# exactly, and "detected", "flagged" and "throttled" are deliberately excluded.
# A literal that does not match any of them is a threat the product cannot
# classify, and nothing errors.
#
# These were spread across three places before 2026-09-21 -- private constants
# in internal/telemetry, a second set in internal/middleware/kind, and sixteen
# bare literals. The vocabulary now lives in internal/telemetry, which owns
# SecurityThreat; kind aliases it, because kind imports telemetry and the
# reverse would be a cycle.
act_hits=$( (find internal cmd pkg -name '*.go' -not -name '*_test.go' -print0 |
	xargs -0 grep -nE 'ActionTaken: *"' 2>/dev/null |
	drop_comment_hits) || true)

if [ -n "$act_hits" ]; then
	err "a bare ActionTaken literal was written instead of the shared constant"
	printf '%s\n' "$act_hits"
	printf '  Use telemetry.ActionBlocked / ActionChallenged / ActionShunned /\n'
	printf '  ActionDetected / ActionFlagged / ActionThrottled, or kind.Action*\n'
	printf '  from a middleware. A value outside that set is a threat the\n'
	printf '  dashboard cannot classify and the mitigated tile never counts.\n'
else
	echo "  ok - actions come from the shared vocabulary, not a literal"
fi

note "12/13 CORS-preflight is not a way out of a deny decision"
# kind.IsCorsPreflight reads three values, every one of them written by the
# client: the OPTIONS method, an Origin header and an Access-Control-Request-
# Method header. A boundary that calls next.ServeHTTP when it is true is opt-out
# by request -- the caller names the shape that exempts it.
#
# Five did. IPMitigation, UserMitigation, the reputation blocker, the CEL policy
# and the WAF each waved a preflight straight through, and IPFilter and
# HostFilter had done the same before them. On the HTTP entrypoint it was
# unreachable at the time, because a CORS middleware at chain[0] answered
# preflights first -- but buildPlainHTTPHandler did not include it, so on any
# plaintext smart-TCP entrypoint an OPTIONS request with two headers reached the
# origin while the same request as a GET got 403. That middleware is gone
# (ADR-0015): every listener's preflights now meet every deny decision, which
# makes this check the only thing between a preflight and the origin. An
# OPTIONS request is a request: it carries a query string, it may carry a body,
# and the backend answers it.
#
# The files below may call it, and they share a property the deny decisions do
# not -- the request genuinely cannot satisfy the check:
#
#   kind/core.go              declares it
#   transform/cors*.go        answers the preflight; that is the job
#   transform/xfcc.go         deletes any inbound X-Forwarded-Client-Cert
#                             unconditionally *before* this branch, so the
#                             branch only declines to add gateway identity
#   auth/*.go                 browsers do not send credentials on a preflight,
#                             so requiring them breaks every browser
#   security/challenge/       a preflight cannot run a JavaScript challenge
#     bot_management,turnstile  or carry a Turnstile token
#   traffic/compress.go       response compression, which a preflight has no
#                             body to benefit from. Skipping it changes the
#                             size of the caller's own response and nothing
#                             else.
#
# The rate limiter, the connection limiters and the body cap used to be on this
# list as a known gap. They are not exemptions any more: a limit a caller steps
# out of by naming a shape is not a limit, and browsers cache a preflight for
# its max age (the default CORS policy sends 86400), so legitimate preflight
# volume is a rounding error against any cap worth setting.
#
# In every allowed case the real request that follows is still checked.
cors_allowed='^(internal/middleware/kind/core\.go|internal/middleware/auth/(auth|forwardauth|hmac|oauth2_introspection)\.go|internal/middleware/security/challenge/(bot_management|turnstile)\.go|internal/middleware/traffic/compress\.go|internal/middleware/transform/(cors|cors_factory|xfcc)\.go):'
cors_hits=$( (find internal cmd pkg -name '*.go' -not -name '*_test.go' -print0 |
	xargs -0 grep -nE '\bIsCorsPreflight\(' 2>/dev/null |
	drop_comment_hits |
	grep -vE "$cors_allowed") || true)

if [ -n "$cors_hits" ]; then
	err "a security boundary exempts CORS preflights"
	printf '%s\n' "$cors_hits"
	printf '  IsCorsPreflight is three values the client writes, so skipping on\n'
	printf '  it lets any caller opt out by sending OPTIONS with two headers.\n'
	printf '  If the check genuinely cannot be satisfied by a preflight (a\n'
	printf '  credential, an interactive challenge) add the file to\n'
	printf '  cors_allowed above and say why. Otherwise let the check run: a\n'
	printf '  preflight is a request, and the backend answers it.\n'
else
	echo "  ok - no deny decision is skippable by naming a preflight"
fi

note "13/13 client addresses are read under the configured trust"
# GetClientIP(r, true) resolves the client with Cloudflare trust forced on,
# whatever the operator configured: from any address in Cloudflare's published
# ranges, CF-Connecting-IP names the client. Twenty-four sites read it that
# way, among them the SQLi and XSS scanners' loopback skip, so such a request
# could name 127.0.0.1 and go unscanned. It was latent only because every
# listener runs the entrypoint middleware first and its answer wins.
#
# Only the resolver decides whom to trust; everything else reads its answer
# with request.ClientAddr. A literal true here is never right.
forced_trust=$( (find internal cmd pkg -name '*.go' -not -name '*_test.go' -print0 |
	xargs -0 grep -nE 'GetClientIP\([^)]*,[[:space:]]*true\)' 2>/dev/null |
	drop_comment_hits) || true)

if [ -n "$forced_trust" ]; then
	err "a client address is resolved with Cloudflare trust forced on"
	printf '%s\n' "$forced_trust"
	printf '  Read the address the entrypoint resolved with request.ClientAddr(r);\n'
	printf '  only the resolver passes the operator trust setting to GetClientIP.\n'
else
	echo "  ok - no client address is resolved with trust forced on"
fi

# The same rule one step earlier: nothing outside the resolver reads a
# forwarding header the client writes. GetIPFingerprint fell back to the
# leftmost X-Forwarded-For, read raw, and that string became the class half of
# the reputation identity -- a score the client could name (dataplane F10, ADR
# 0058). The resolver (internal/request) believes the header only from a
# trusted peer. The proxy and forward auth read it to *forward* it, which is
# their job, never to decide who the client is.
fwd_allowed='^(internal/request/|pkg/proxy/(proxy|websocket)\.go:|internal/middleware/auth/forwardauth\.go:)'
fwd_reads=$( (find internal cmd pkg -name '*.go' -not -name '*_test.go' -print0 |
	xargs -0 grep -nE 'Header(\.(Get|Values)\(|\[)"X-(Forwarded-For|Real-I[Pp])"' 2>/dev/null |
	drop_comment_hits |
	grep -vE "$fwd_allowed") || true)

if [ -n "$fwd_reads" ]; then
	err "a forwarding header the client writes is read outside the resolver"
	printf '%s\n' "$fwd_reads"
	printf '  X-Forwarded-For and X-Real-IP are whatever the client sent unless\n'
	printf '  the peer is a trusted proxy. Read the client with request.ClientAddr(r)\n'
	printf '  or telemetry.ClientIPOf(r), which ask the resolver.\n'
else
	echo "  ok - forwarding headers are read only by the resolver and the forwarders"
fi

printf '\n'
if [ "$fail" -ne 0 ]; then
	printf '\033[31msecurity invariant check failed\033[0m\n'
	exit 1
fi
printf '\033[32mall security invariants hold\033[0m\n'
