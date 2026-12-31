# Build and verification entry points. Run from the repository root.
#
#   make all        build everything and run every test
#   make check      the full gate a pull request must pass: license split,
#                   public-content lint, docs site, vendored crates, size
#                   budgets, versions, script self-tests, formatting, clippy,
#                   dependency policy, tests, Windows cross-build
#   make windows    cross-build the Windows targets (needs cargo-xwin)
#   make android    cross-build the Android targets (needs the NDK; see
#                   scripts/android-build.sh)
#   make lab-image  build the lab container image
#   make lab-up     start the lab topology
#   make lab-all    run the lab and write target/lab-work-1/lab.json by default
#   make bench      run the performance measurement
#
# scripts/check.Dockerfile is an image with every tool make check needs.
CARGO ?= cargo

.PHONY: all build test check fmt fmt-check clippy deny windows android lab-image lab-up lab-down lab-all bench clean

all: build test

build:
	$(CARGO) build --workspace --all-targets

# The packet feature of the C ABI is off in a workspace build, so it is linted
# and tested on its own.
test:
	$(CARGO) test --workspace
	$(CARGO) test -p latchet-proto -p latchet-core -p latchet -p latchet-ffi
	$(CARGO) test -p latchet-core --no-default-features --lib
	$(CARGO) test -p latchet --no-default-features
	$(CARGO) test -p latchet-core --features transport-probe
	$(CARGO) test -p latchet-ffi --features packet
	$(CARGO) test -p latchet --features track-alloc
	$(CARGO) test -p latchet-ffi --features track-alloc

check: licenses site lint-public third-party size-budgets versions script-self-tests fmt-check clippy deny ffi-base test windows

# The AGPL-3.0 server and relay stay apart from the Apache-2.0 crates.
.PHONY: licenses
licenses:
	python3 scripts/check-licenses.py

# third_party/quinn-proto must be the crates.io release plus its patches.
.PHONY: third-party
third-party:
	bash scripts/vendor-quinn-proto.sh --check

.PHONY: size-budgets
size-budgets:
	python3 scripts/check-size-budgets.py --self-test
	python3 scripts/check-size-budgets.py --budgets scripts/size-budgets.json --validate-budgets --resource-json docs/resource-usage.json

.PHONY: versions
versions:
	python3 scripts/check-versions.py

.PHONY: script-self-tests
script-self-tests:
	bash scripts/publish-r2.sh --self-test
	python3 scripts/gen-pkg-manifests.py --self-test
	bash scripts/xwin.sh --self-test
	python3 lab/lib/summarize.py --self-test
	bash scripts/test-ci-scope.sh

# The documentation site: sync the sources, build with Astro Starlight (Node 22,
# npm ci --ignore-scripts when site/node_modules is missing), then check the
# output. CLOUD_DOCS=<dir> also mounts the hosted-service pages.
.PHONY: site
site:
	python3 scripts/check-site-licenses.py --self-test
	python3 scripts/test-site.py
	bash scripts/site.sh $(if $(CLOUD_DOCS),--cloud $(CLOUD_DOCS))
	python3 scripts/test-site.py
	python3 scripts/check-site-urls.py $(if $(CLOUD_DOCS),--cloud)

# Browser checks against the built site (Playwright + axe-core). Not part of
# `make check` because it needs Chromium; CI runs it in the site-browser job.
.PHONY: site-browser
site-browser:
	bash scripts/test-site-browser.sh

# Tests of the C client for microcontrollers, with and without sanitizers. Not part
# of `make check`: it downloads mbedTLS unless MBEDTLS_DIR is set.
.PHONY: mcu-device
mcu-device:
	@if [ -n "$(MBEDTLS_DIR)" ]; then \
		mbedtls_dir="$(abspath $(MBEDTLS_DIR))"; \
	else \
		examples/mcu-device/fetch-mbedtls.sh target/mcu-device/mbedtls || exit 1; \
		mbedtls_dir="$(CURDIR)/target/mcu-device/mbedtls/mbedtls-3.6.8"; \
	fi; \
	$(MAKE) -C examples/mcu-device MBEDTLS_DIR="$$mbedtls_dir" test && \
	$(MAKE) -C examples/mcu-device MBEDTLS_DIR="$$mbedtls_dir" test-sanitize

# Lints the generated site too, so it runs after the site is built.
.PHONY: lint-public
lint-public:
	bash scripts/lint-public.sh
	python3 scripts/gen-docs.py --check

fmt:
	$(CARGO) fmt --all

fmt-check:
	$(CARGO) fmt --all -- --check

clippy:
	$(CARGO) clippy --workspace --all-targets -- -D warnings
	$(CARGO) clippy -p latchet-proto -p latchet-core -p latchet -p latchet-ffi --all-targets -- -D warnings
	$(CARGO) clippy -p latchet-core --no-default-features --lib -- -D warnings
	$(CARGO) clippy -p latchet --no-default-features --all-targets -- -D warnings
	$(CARGO) clippy -p latchet-core --features transport-probe --all-targets -- -D warnings
	$(CARGO) clippy -p latchet-ffi --features packet --all-targets -- -D warnings
	$(CARGO) clippy -p latchet --features track-alloc --all-targets -- -D warnings
	$(CARGO) clippy -p latchet-ffi --features track-alloc --all-targets -- -D warnings

deny:
	$(CARGO) deny check

# The base C library must not link the IP stack that packet mode needs.
.PHONY: ffi-base
ffi-base:
	bash scripts/check-ffi-base.sh

windows:
	$(CARGO) xwin clippy --target x86_64-pc-windows-msvc \
		-p latchet-proto -p latchet-sys -p latchet-net -p latchet-core -p latchet -p latchet-cli -p latchet-tun -- -D warnings
	$(CARGO) xwin build --target x86_64-pc-windows-msvc \
		-p latchet-proto -p latchet-sys -p latchet-net -p latchet-core -p latchet -p latchet-cli -p latchet-tun
	CARGO=$(CARGO) bash scripts/xwin.sh clippy --target aarch64-pc-windows-msvc \
		-p latchet-proto -p latchet-sys -p latchet-net -p latchet-core -p latchet -p latchet-cli -p latchet-tun -- -D warnings
	CARGO=$(CARGO) bash scripts/xwin.sh build --target aarch64-pc-windows-msvc \
		-p latchet-proto -p latchet-sys -p latchet-net -p latchet-core -p latchet -p latchet-cli -p latchet-tun

android:
	scripts/android-build.sh

lab-image:
	lab/build-image.sh

lab-up:
	lab/up.sh

lab-down:
	lab/down.sh

lab-all:
	lab/run-all.sh

bench:
	lab/bench.sh

clean:
	$(CARGO) clean
