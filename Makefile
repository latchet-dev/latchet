# Build and check a public checkout. Run make check from the repository root.
CARGO ?= cargo

.PHONY: all build test check lint-public fmt-check clippy deny windows
all: build test
check: lint-public
lint-public:
	bash scripts/lint-public.sh

ifneq ($(wildcard Cargo.toml),)
all: build test
check: fmt-check clippy deny test windows
build:
	$(CARGO) build --workspace --all-targets

test:
	$(CARGO) test --workspace

fmt-check:
	$(CARGO) fmt --all -- --check

clippy:
	$(CARGO) clippy --workspace --all-targets -- -D warnings

deny:
	$(CARGO) deny check

WINDOWS_PACKAGES = -p latchet-proto -p latchet-core -p latchet -p latchet-cli -p latchet-tun
windows:
	$(CARGO) xwin clippy --target x86_64-pc-windows-msvc $(WINDOWS_PACKAGES) -- -D warnings
	$(CARGO) xwin build --target x86_64-pc-windows-msvc $(WINDOWS_PACKAGES)
endif

ifneq ($(wildcard go.mod),)
GO ?= go
GO_OS := $(shell $(GO) env GOOS)
GO_ARCH := $(shell $(GO) env GOARCH)
ARCHIVE := lib/$(GO_OS)_$(GO_ARCH)/liblatchet_ffi.a
check: all
build test: $(ARCHIVE)
build:
	CGO_ENABLED=1 $(GO) build ./...

test:
	CGO_ENABLED=1 $(GO) test ./...

.PHONY: force
$(ARCHIVE): force
	cd native && $(CARGO) build --release -p latchet-ffi --target-dir target
	mkdir -p $(@D)
	cp native/target/release/liblatchet_ffi.a $@
endif

ifneq ($(wildcard scripts/vendor-quinn-proto.sh),)
check: third-party
.PHONY: third-party
# third_party/quinn-proto must be the crates.io release plus its patches.
third-party:
	bash scripts/vendor-quinn-proto.sh --check
endif

ifneq ($(wildcard scripts/gen-docs.py),)
check: docs-check
.PHONY: docs-check
docs-check:
	python3 scripts/gen-docs.py --check
endif

ifneq ($(wildcard lab/build-image.sh),)
.PHONY: lab-image lab-up lab-down lab-all
lab-image:
	lab/build-image.sh
lab-up:
	lab/up.sh
lab-down:
	lab/down.sh
lab-all:
	lab/run-all.sh
endif

ifneq ($(wildcard scripts/site-sync.py),)
check: site
lint-public: site
.PHONY: site
site:
	python3 scripts/check-site-licenses.py --self-test
	python3 scripts/test-site.py
	bash scripts/site.sh
	python3 scripts/test-site.py
	python3 scripts/check-site-urls.py
endif
