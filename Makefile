VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
HAS_EBPF := $(wildcard internal/ebpf/gateon_ebpf_bpf*.go)
ifeq ($(HAS_EBPF),)
	BUILD_TAGS ?= noebpf
else
	BUILD_TAGS ?=
endif
# Container runtime for ebpf-docker. podman is a drop-in replacement and is the
# likely one to have on a Mac without Docker Desktop: `make ebpf-docker CONTAINER=podman`.
CONTAINER ?= docker
LDFLAGS = -s -w -X main.Version=$(VERSION)
GOBUILD = go build -v -ldflags="$(LDFLAGS)" -trimpath -tags=$(BUILD_TAGS)

# Every `go run tool@version` below builds the tool with the toolchain that tool's
# own go.mod asks for, not the one this project's go.mod asks for: outside the
# module, Go only switches up from the local install. On a machine whose local
# Go is older than go.mod, golangci-lint came out built with go1.26 and refused
# the tree ("the Go language version (go1.26) used to build golangci-lint is
# lower than the targeted Go version (1.27.3)"), so `make lint-new` failed for
# everyone except CI, where setup-go installs the go.mod version as the local
# one. Resolving the project toolchain once, inside the module, and exporting it
# builds every tool with it. An explicit GOTOOLCHAIN in the environment wins.
ifeq ($(origin GOTOOLCHAIN),undefined)
GOTOOLCHAIN := $(shell go env GOVERSION)
endif
export GOTOOLCHAIN

.PHONY: proto models build build-fips release deb test test-race bench clean vuln staticcheck gosec sec check-invariants check-config check-auth-nil check-coverage check-folders check-storm check-compat rust rust-kernel check-kernel check-shared-address conformance conformance-bless conformance-rust storm ebpf ebpf-docker pgo-profile docker fuzz dev dev-sqlite dev-pg-down dev-pg-destroy

## proto: regenerate Go bindings from proto/gateon/v1/*.proto using buf
proto:
	./scripts/buf-generate.sh

## models: compile the default WASM-based AI traffic prediction model.
##         A reactor (-buildmode=c-shared), not a command: a command's _start
##         exits when main returns and takes the module with it, so it can
##         never answer a prediction. Build custom models (--ai-model) the
##         same way.
models:
	GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -trimpath -o internal/ai/models/default/model.wasm ./internal/ai/models/default

## ebpf: compile the XDP/eBPF C program and (re)generate the bpf2go Go bindings.
##       Requires a Linux host with clang/llvm + libbpf headers + kernel headers.
##       The generated gateon_ebpf_bpf*.go and *.o are build artifacts and are
##       NOT committed — ci.yml, security.yml, release.yml and the Dockerfile all
##       install clang and run this step, the same way proto/ and ui/services/gen
##       are regenerated rather than tracked. On macOS use `make ebpf-docker`.
ebpf:
	go generate ./internal/ebpf/...

## ebpf-docker: same as `ebpf` but runs the codegen inside a Linux container so
##              it is reproducible from macOS/Windows (no local BPF toolchain
##              needed). Generated artifacts land in the working tree, ignored.
ebpf-docker:
	$(CONTAINER) build -f internal/ebpf/Dockerfile.gen -t gateon-ebpf-gen .
	$(CONTAINER) run --rm -v "$(CURDIR)":/src:Z -w /src gateon-ebpf-gen \
		sh -c 'go generate ./internal/ebpf/...'

## build: build the gateon binary for the current host. The Go toolchain automatically
##        applies Profile-Guided Optimization when cmd/gateon/default.pgo exists.
## ui-assets: build the dashboard and sync it into the embed directory.
##            Without this the binary embeds whatever internal/ui/dist held at
##            checkout, so a local build silently ships a stale dashboard.
ui-assets:
	cd ui && bun run build
	go run ./scripts/sync_assets.go

build: models ui-assets
	mkdir -p dist
	$(GOBUILD) -o dist/gateon ./cmd/gateon

## release: build optimized linux binaries for production (amd64 and arm64).
release: models
	mkdir -p dist
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o dist/gateon-amd64 ./cmd/gateon
	GOOS=linux GOARCH=arm64 $(GOBUILD) -o dist/gateon-arm64 ./cmd/gateon

## deb: build the .deb packages for amd64 and arm64 using nfpm.
deb: release
	@# nFPM standalone doesn't always expand env vars in 'src' fields, so we use sed to pre-process the config.
	sed 's/$${ARCH}/amd64/g' nfpm.yaml > dist/nfpm-amd64.yaml
	sed 's/$${ARCH}/arm64/g' nfpm.yaml > dist/nfpm-arm64.yaml
	VERSION=$(VERSION) ARCH=amd64 go run github.com/goreleaser/nfpm/v2/cmd/nfpm@latest pkg --config dist/nfpm-amd64.yaml --target dist/gateon_amd64.deb
	VERSION=$(VERSION) ARCH=arm64 go run github.com/goreleaser/nfpm/v2/cmd/nfpm@latest pkg --config dist/nfpm-arm64.yaml --target dist/gateon_arm64.deb

## pgo-profile: capture a CPU profile from representative benchmarks and install
##              it as cmd/gateon/default.pgo, which `make build`/`go build` then
##              apply automatically (PGO). The benchmarks exercise the full
##              request path (proxy + middleware chain). For best results in
##              production, replace it with a profile captured live from the
##              pprof endpoint: set GATEON_PPROF_ADDR and fetch
##              /debug/pprof/profile?seconds=60 under real load.
##              -o is not optional: `go test` KEEPS the compiled test binary in
##              the current directory whenever a profiling flag is passed, so
##              without it this target drops ~150MB of untracked middleware.test
##              and proxy.test into the repository root, where neither is
##              gitignored and both are one `git add -A` away from a commit.
pgo-profile:
	mkdir -p dist
	go test -run '^$$' -bench 'ServeHTTP|GetOrCreateProxy' -benchtime 3s \
		-o dist/pgo-proxy.test -cpuprofile dist/pgo-proxy.prof ./pkg/proxy/
	go test -run '^$$' -bench 'InfraChain' -benchtime 3s \
		-o dist/pgo-mw.test -cpuprofile dist/pgo-mw.prof ./internal/middleware/
	go tool pprof -proto dist/pgo-proxy.prof dist/pgo-mw.prof > cmd/gateon/default.pgo
	@echo "Wrote cmd/gateon/default.pgo — 'make build' now applies PGO."

## docker: build the production container image (multi-stage, CGO-free static).
docker:
	docker build -t gateon:latest .

## build-fips: build the gateon binary with FIPS 140-2 compliance (BoringCrypto)
build-fips:
	GOEXPERIMENT=boringcrypto go build -v -o dist/gateon-fips ./cmd/gateon

## test: run all tests
test:
	go test -v ./...

## test-race: run all tests with the race detector enabled, in a random order
##             -shuffle=on is not decoration. internal/server and
##             internal/telemetry both passed in declaration order and failed
##             in others, because tests shared package-level caches and a
##             process-global store that InitPathStatsStore silently declines
##             to replace. A suite that only passes in one order is not
##             testing what it claims in any order, and it can mask a
##             regression as easily as it can produce a flake.
test-race:
	go test -race -shuffle=on ./...

## test-fp: measure the WAF's false-positive rate against the benign corpus.
##          Replays internal/middleware/security/waf/testdata/benign/*.jsonl — traffic ordinary
##          applications serve — at paranoia 1 and 2 and fails on any refusal that
##          is not recorded.
##
##          Why this exists as its own target: the attack corpus proves the WAF
##          blocks attacks, and on its own that number is meaningless, because a
##          WAF that refuses everything scores perfectly on it. The control used to
##          be eleven hand-written cases, which cannot tell a 0.01% false-positive
##          rate from a 5% one — and 5% of a real site's traffic is an outage.
##
##          The gate ratchets rather than demanding zero on day one. Refusals that
##          exist today carry a known_fp entry with a written reason; the build
##          fails on any NEW one, and also when a recorded one starts passing, so a
##          fix gets promoted instead of sitting in the file forever.
##
##          It measures two things, because the gateway refuses requests for two
##          different reasons and one number cannot cover both:
##
##            * the WAF, on request *content* — 405 samples at paranoia 1 and 2;
##            * the always-on chain, on client *identity and history* — replayed
##              sessions, where the question is whether one client's behaviour
##              refuses another. A stateless corpus cannot reach that, and all
##              three defects found there in 2026-09 were silent.
##
##          Prints the rate for each; full log in dist/fp.txt.
##
##          Not a pipeline: `go test | grep` returns grep's exit status, so the
##          target would report success on a red gate. The status is captured
##          before anything filters the output.
test-fp:
	@mkdir -p dist
#          Both packages: the corpus lives with the engine in .../security/waf,
#          the chain harness with the middleware chain in .../security. Naming
#          only one is how this gate goes green without running.
	@go test ./internal/middleware/security/ ./internal/middleware/security/waf/ \
		-run 'TestWAFFalsePositives|TestBenignCorpus|TestChain' -v \
		> dist/fp.txt 2>&1; \
		status=$$?; \
		grep -E 'corpus at PL|chain false-positive|FALSE POSITIVE|RECORDED FALSE|^(ok|FAIL)' dist/fp.txt || true; \
		grep -q 'chain false-positive' dist/fp.txt || { \
			echo "test-fp: the chain false-positive harness did not run — check the package list above"; \
			exit 1; }; \
		exit $$status

## bench: run benchmarks with allocation tracking, sampled for benchstat.
##        Writes dist/bench.txt; compare two runs with
##          go run golang.org/x/perf/cmd/benchstat@latest old.txt new.txt
##        Only ever compare runs from the same machine, otherwise the delta is
##        measuring the hardware.
##
##        internal/middleware is included because it is the full infrastructure
##        chain every proxied request passes through — the proof AGENTS.md asks
##        for on hot-path changes — and it was missing here.
##
##        -benchtime 1s -count 8, not the previous 100x: 100 iterations is far
##        too few to settle, and it reported BenchmarkBufferPoolGetPut at 62ns
##        against 4.6ns when actually given time to run. A benchmark that
##        reports a number an order of magnitude out is worse than none, because
##        it gets quoted.
bench:
	mkdir -p dist
	go test -run '^$$' -bench . -benchmem -benchtime 1s -count 8 \
		./internal/middleware/ ./pkg/proxy/ ./internal/telemetry/ | tee dist/bench.txt

## fuzz:  run one fuzz target for FUZZTIME, the way the weekly CI job does.
##        make fuzz FUZZ_PKG=./internal/middleware/security FUZZ=FuzzGraphQLFirewall FUZZTIME=10m
##        The corpus grows in $$(go env GOCACHE)/fuzz and survives between runs;
##        a crasher is written to $$(FUZZ_PKG)/testdata/fuzz/$$(FUZZ)/, and
##        committing that file makes it a permanent seed that runs on every
##        `go test`. -run '^$$' skips the package's ordinary tests, which the
##        per-PR suite already covers. go test's -timeout bounds the seed pass
##        only (testing stops the alarm before fuzzing starts), so an hour of
##        fuzzing needs no -timeout of its own.
FUZZ_PKG ?= ./internal/middleware/security
FUZZ ?= FuzzGraphQLFirewall
FUZZTIME ?= 1m
fuzz:
	go test -run '^$$' -fuzz '^$(FUZZ)$$' -fuzztime $(FUZZTIME) $(FUZZ_PKG)

## vuln: scan for known vulnerabilities in dependencies and code (govulncheck)
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

## staticcheck: run staticcheck static analysis for both GOOS values the tree
##              builds for, because build tags make a single-platform run a
##              partial one. A _linux.go or _linux_test.go file does not exist as
##              far as a macOS run is concerned, so CI was the first thing that
##              ever compiled it -- twice now a dead symbol behind a linux tag
##              was found by CI and not by the developer who wrote it.
##
##              The binary is installed and *then* pointed at a GOOS, rather than
##              `GOOS=linux go run ...`, which cross-compiles the linter itself
##              for Linux and cannot execute it on a Mac.
##
##              Requires generated code to be present: run `make proto` and
##              `make ebpf` (or `make ebpf-docker` off Linux) first, or the
##              GOOS=linux pass fails on the bpf2go symbols rather than on
##              anything you wrote. CI generates both before it runs this.
##
##              Pinned to a commit, not @latest: the newest release (2026.2.1)
##              is built against an x/tools that cannot read Go 1.27.2's export
##              data ("export data version 5 is greater than maximum supported
##              version 4") and fails on every package. Move to a tagged release
##              once one supports 1.27.2. security.yml pins the same version.
STATICCHECK_VERSION ?= v0.7.0-0.dev.0.20261009230814-452d5bb86b45
staticcheck:
	@if [ ! -f internal/ebpf/gateon_ebpf_bpf.o ]; then \
		echo "staticcheck: internal/ebpf/gateon_ebpf_bpf.o is missing, so the"; \
		echo "  GOOS=linux pass would fail on generated symbols instead of on your"; \
		echo "  code. Generate it first:"; \
		echo ""; \
		echo "      make ebpf          # on Linux, with a BPF toolchain"; \
		echo "      make ebpf-docker   # anywhere else"; \
		echo ""; \
		exit 1; \
	fi
	@dir="$$(mktemp -d)"; \
	GOBIN="$$dir" go install honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION) || exit 1; \
	for goos in linux darwin; do \
		echo "==> staticcheck GOOS=$$goos"; \
		GOOS=$$goos "$$dir/staticcheck" ./... || exit 1; \
	done

## gosec: run the gosec security scanner.
##        G115 (integer conversion overflow) is excluded: it fires 81 times on
##        int->int32/uint conversions that are bounded by construction, and a
##        gate nobody can read is a gate nobody runs. Exclude-dirs cover
##        generated protobuf, the e2e harness, and Go files vendored inside the
##        bun cache and node_modules under ui/. They name those directories, not
##        ui: an exclude matches a directory name at any depth, and "ui" also
##        hid internal/ui, the Go code that serves the dashboard.
## Pinned to a commit for the reason staticcheck is: gosec v2.29.0 cannot read
## Go 1.27.2's export data, so every package fails to type-check and the SSA
## taint rules (G703, G704, G710) silently skip. security.yml pins the same.
GOSEC_VERSION ?= v2.29.1-0.20261009120814-7b1b5cebe007
gosec:
	go run github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION) \
		-exclude=G115 \
		-exclude-dir=proto -exclude-dir=tests -exclude-dir=node_modules -exclude-dir=.bun-cache \
		-exclude-generated \
		./...

## check-invariants: assert the auth/storage/test-hygiene invariants that have
##                    no compile-time protection (see scripts/ for why each exists)
check-invariants:
	./scripts/check-security-invariants.sh

## check-config: assert every *Config proto field is read by some Go code.
##               Catches controls that render in the dashboard and do nothing --
##               twice now those were security controls reporting success while
##               enforcing nothing. Known debt lives in
##               scripts/checkconfig/baseline.txt; only new offenders fail.
check-config:
	go run ./scripts/checkconfig

## check-folders: assert arch's ten-file package limit as a ratchet. The nine
##                packages already over it are pinned at their current size in
##                scripts/checkfolders/baseline.txt: they may shrink, they may
##                not grow, and a tenth may not appear. Splitting all nine is a
##                months-long refactor of the request path; leaving the rule
##                unenforced is how they got this big.
check-folders:
	go run ./scripts/checkfolders

## storm: regenerate internal/db/gen from the models in internal/db/model, once
##        per engine (ADR 0111). The output is committed; run this after
##        editing a model and commit both.
storm:
	go tool storm generate internal/db/gen/pg
	go tool storm generate -dialect sqlite internal/db/gen/sqlite

## check-storm: fail if internal/db/gen is not what `make storm` would write.
##              Needs no database.
check-storm:
	go tool storm verify -stale internal/db/gen/pg
	go tool storm verify -stale -dialect sqlite internal/db/gen/sqlite

## check-compat: assert the last release upgrades to this tree and rolls back.
##               Downloads the latest release's tarball, checks it against that
##               release's checksums, and runs the two binaries as real
##               processes on one configuration and one database, SQLite and
##               PostgreSQL: the release creates the state, this build starts
##               on it, the release starts again on what this build left. A
##               self-upgrade rolls back by putting the old binary back, so a
##               migration the old binary cannot read breaks every rollback
##               after it ships. It also has this tree's helper put the
##               release's binary back, as `gateon upgrade --rollback` does,
##               and waits for that binary to answer (ADR 0105); that needs
##               /var/lib/gateon-upgrade, which the script creates and removes.
##               Needs GATEON_TEST_POSTGRES_DSN; nothing in it may skip. See
##               ADR 0102.
check-compat:
	./scripts/check-compat.sh

## rust: the Rust workspace's own gate: formatting, clippy, tests.
rust: rust-kernel
	rust/gateon-kernel/build.sh clippy
	cd rust && cargo fmt --check
	cd rust && cargo clippy --locked --release --all-targets -- -D warnings
	cd rust && cargo test --locked --release

## rust-kernel: compile the filter that the Rust gateway puts into the kernel
##              (ADR 0158), for the gateway to hold.
rust-kernel:
	rust/gateon-kernel/build.sh

## check-kernel: run that filter in the kernel of this machine, on a network
##               card made for it. It needs root, and fails without.
check-kernel: rust-kernel
	./scripts/kernel-check.sh

## check-shared-address: two gateways that share an address, each of them killed
##               and started again under a client (ADR 0161). It needs root,
##               and fails without.
check-shared-address: rust-kernel
	./scripts/shared-address-check.sh

## conformance: run a gateway as a real process and hold it to what the suite
##              in rust/gateon-conformance records (ADR 0120): every management
##              route and call for every role, every middleware, routing, TLS,
##              WebSocket, TCP, malformed requests, and the WAF's verdicts. It
##              builds this tree unless GATEON_CONFORMANCE_BINARY names another
##              gateway, which is how the Rust one will be held to the same.
##              Nothing in it may skip.
conformance:
	./scripts/conformance.sh $(CONFORMANCE_ARGS)

## conformance-rust: hold the Rust gateway to the same records, in the suites
##              it is meant to pass so far. A suite is added here when it
##              passes and never leaves. Where the two gateways differ on
##              purpose, surface/differences.json says what the Rust one
##              answers and why, and an entry that is no longer true fails.
RUST_SUITES := sign-in management proxy wire configuration middlewares waf
conformance-rust: rust-kernel
	cd rust && cargo build --locked --release -p gateon
	GATEON_CONFORMANCE_BINARY=$(CURDIR)/rust/target/release/gateon ./scripts/conformance.sh \
		$(addprefix --only ,$(RUST_SUITES)) \
		--differences $(CURDIR)/rust/gateon-conformance/surface/differences.json

## conformance-bless: record what this tree answers as the new truth, after a
##                    change that is meant to alter it. Read the diff: every
##                    changed line is a client that will see something new.
conformance-bless:
	./scripts/conformance.sh --bless

## check-auth-nil: assert no auth.Service is compared against nil, with types
##                 resolved rather than names matched. check-invariants greps for
##                 `.AuthManager == nil` and three siblings; that missed a
##                 comparison on a parameter, which authorized the system log
##                 stream whenever the service was absent. Both checks are kept:
##                 the grep is instant and needs no build, this one is thorough.
check-auth-nil:
	go run ./scripts/checkauthnil

## check-coverage: assert no package loses its tests or drops below its recorded
##                 floor. A ratchet, not a target -- see scripts/checkcoverage.
##
##                 cmd/gateon is excluded: `go test -cover` over the whole tree
##                 fails to link it against the proto package on Go 1.27 with
##                 "fingerprint mismatch", while the same package builds, tests
##                 and covers cleanly on its own. That is a toolchain problem,
##                 not a coverage one, and gating on it would make this target
##                 red for a reason it cannot describe.
##
##                 The baseline is authoritative for LINUX, because CI is what
##                 enforces it. Packages with build-tagged platform files cover
##                 differently elsewhere: on macOS internal/ebpf and
##                 internal/phantom compile only their stubs, so a smaller
##                 denominator reads as higher coverage. Running this on a Mac
##                 will print "rose" notes for those two; that is the platform
##                 talking, not progress.
##
##                 -race -shuffle=on so this is the same run as test-race rather
##                 than a second, weaker one. CI ran the suite twice, under the
##                 race detector and then again for coverage without it, so the
##                 instrumented run never counted coverage and the coverage run
##                 never looked for races. Timing bugs show on the slow run: the
##                 Postgres shun-ageing flake fixed in PR #42 surfaced in the
##                 coverage run because a test straddled a second boundary.
##                 One run with both kinds of instrumentation is the slowest
##                 and so the most likely to expose them, and it costs one pass
##                 instead of two. With -race, -cover counts in atomic mode;
##                 the statement percentages are the same as in set mode.
##
##                 -timeout 20m because go test's default of ten minutes per
##                 test binary is a limit nobody chose, and internal/api met it:
##                 under -race and -cover on a CI runner it took 602 s and was
##                 killed by the timeout inside a test that was still migrating
##                 (366 s on a 4-core workstation). The suite under the slowest
##                 instrumentation needs a ceiling set for it, not inherited.
check-coverage:
	@go test -race -shuffle=on -cover -timeout 20m $$(go list ./... | grep -v 'cmd/gateon') | tee /dev/stderr | go run ./scripts/checkcoverage

## sec: run the full local security gate (vet + vuln + staticcheck + gosec + invariants)
sec: vuln staticcheck gosec check-invariants check-config check-auth-nil check-folders check-storm
	go vet ./...

## lint: run golangci-lint over the whole tree (reports pre-existing debt too)
##
## Pinned rather than @latest for the reason the generators in go.mod's `tool`
## block are: @latest made the gate whatever upstream tagged that morning, so a
## new linter release could fail a PR for code it never touched, and two runs a
## day apart were not the same check. Bump deliberately; CI uses this target.
GOLANGCI_LINT_VERSION ?= v2.15.0
GOLANGCI_LINT = go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
lint:
	$(GOLANGCI_LINT) run ./...

## lint-new: lint only code changed since LINT_BASE (default: origin/main).
##           This is the gate for new work — it ignores pre-existing findings.
LINT_BASE ?= origin/main
lint-new:
	$(GOLANGCI_LINT) run \
		--new-from-rev=$(LINT_BASE) --whole-files=false ./...

## lint-fix: apply the formatters (gofmt + goimports) via golangci-lint
lint-fix:
	$(GOLANGCI_LINT) fmt ./...

## dev: run gateon locally with the sample config in dev/, against PostgreSQL in
##      an Apple container (macOS 15+, `brew install container jq`). Dashboard
##      http://localhost:8080, login admin/admin -- dev only; see doc/development.md.
##      Pass flags through DEV_FLAGS, e.g. `make dev DEV_FLAGS="--clean --ui"`.
dev:
	./scripts/dev.sh $(DEV_FLAGS)

## dev-sqlite: the same on SQLite under dev/.data, no container needed.
dev-sqlite:
	./scripts/dev.sh --sqlite $(DEV_FLAGS)

## dev-pg-down: stop the dev Postgres container, keep its data.
dev-pg-down:
	./scripts/dev-postgres.sh down

## dev-pg-destroy: delete the dev Postgres container and its data.
dev-pg-destroy:
	./scripts/dev-postgres.sh destroy

## clean: clean build artifacts
clean:
	go clean
	rm -rf dist/
