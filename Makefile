SHELL := /usr/bin/env bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

CARGO ?= cargo
CARGO_FLAGS ?=
CARGO_TARGET_DIR ?= target
TARGET ?=
PREFIX ?= $(HOME)/.local
DESTDIR ?=
DIST_DIR ?= dist

BINS := hc-client hc-server
TARGET_FLAG := $(if $(TARGET),--target $(TARGET),)
RELEASE_DIR := $(CARGO_TARGET_DIR)/$(if $(TARGET),$(TARGET)/,)release

.PHONY: help check fmt fmt-check lint test test-unit test-e2e ci \
	build build-release install uninstall bench demo \
	package release-tag release clean-dist clean

help: ## Show available targets and usage
	@echo "http-connect build & release targets:"
	@echo ""
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)
	@echo ""
	@echo "Common variables:"
	@echo "  TARGET=<triple>    Cross-compile target (e.g. x86_64-unknown-linux-musl)"
	@echo "  PREFIX=<path>      Install prefix (default: ~/.local)"
	@echo "  DESTDIR=<path>     Staging root prepended to PREFIX for install/uninstall"
	@echo "  DIST_DIR=<path>    Output directory for release archives (default: dist)"
	@echo "  VERSION=<semver>   Build or release version (e.g. 0.2.0 or v0.2.0)"
	@echo "  CARGO_FLAGS=<...>  Extra flags forwarded to cargo (e.g. --locked)"
	@echo "  DRY_RUN=1          Preview tag/release mutations without pushing or calling gh create"
	@echo "  SKIP_CI=1          Skip 'make ci' gate in release-tag / release"
	@echo "  SKIP_BUILD=1       Reuse binaries when both report the requested version"
	@echo "  ALLOW_DIRTY=1      Allow release-tag / release with uncommitted changes"

check: ## Fast compile check across all targets (lib, bins, tests, examples)
	$(CARGO) check --all-targets $(CARGO_FLAGS)

fmt: ## Format all Rust source files with rustfmt
	$(CARGO) fmt --all

fmt-check: ## Verify Rust formatting without modifying files
	$(CARGO) fmt --all -- --check

lint: ## Run clippy across all targets with warnings denied
	$(CARGO) clippy --all-targets $(CARGO_FLAGS) -- -D warnings

test: ## Run all unit and integration tests
	$(CARGO) test $(CARGO_FLAGS)
	./tests/release_version.sh
	./tests/release_draft.sh
	./tests/release_package.sh
	python3 tests/release_notes.py

test-unit: ## Run library unit tests only
	$(CARGO) test --lib $(CARGO_FLAGS)

test-e2e: ## Run all integration tests under tests/
	$(CARGO) test --test '*' $(CARGO_FLAGS)

ci: fmt-check lint test ## Run full local CI checks (fmt-check, lint, test)

build: ## Build debug binaries (hc-client, hc-server)
	version=$$(./scripts/release.sh version) && HC_VERSION="$$version" $(CARGO) build --bins $(TARGET_FLAG) $(CARGO_FLAGS)

build-release: ## Build optimized release binaries (supports TARGET=...)
	version=$$(./scripts/release.sh version) && HC_VERSION="$$version" $(CARGO) build --release --bins $(TARGET_FLAG) $(CARGO_FLAGS)

install: build-release ## Install release binaries to $(DESTDIR)$(PREFIX)/bin
	@for bin in $(BINS); do \
		install -Dm755 "$(RELEASE_DIR)/$$bin" "$(DESTDIR)$(PREFIX)/bin/$$bin"; \
		echo "Installed $(DESTDIR)$(PREFIX)/bin/$$bin"; \
	done

uninstall: ## Remove installed binaries from $(DESTDIR)$(PREFIX)/bin
	@for bin in $(BINS); do \
		path="$(DESTDIR)$(PREFIX)/bin/$$bin"; \
		if [[ -e "$$path" || -L "$$path" ]]; then \
			rm -f "$$path"; \
			echo "Removed $$path"; \
		else \
			echo "Not installed: $$path"; \
		fi; \
	done

bench: ## Run multi-protocol throughput & concurrency benchmark (release mode)
	$(CARGO) run --release --example bench $(CARGO_FLAGS)

demo: ## Run local synthetic traffic & Dashboard demo (:9090 / :9091, no root)
	$(CARGO) run --example demo_traffic $(CARGO_FLAGS)

package: ## Build release binaries and package tarball + SHA256 into $(DIST_DIR)
	TARGET="$(TARGET)" DIST_DIR="$(DIST_DIR)" CARGO="$(CARGO)" \
		CARGO_FLAGS="$(CARGO_FLAGS)" CARGO_TARGET_DIR="$(CARGO_TARGET_DIR)" \
		./scripts/release.sh package

release-tag: ## Verify CI, create annotated v<version> tag, and push to trigger CI release
	CARGO="$(CARGO)" CARGO_FLAGS="$(CARGO_FLAGS)" CARGO_TARGET_DIR="$(CARGO_TARGET_DIR)" \
		./scripts/release.sh tag

release: ## Verify CI, package locally, and create or update a matching GitHub draft via gh
	TARGET="$(TARGET)" DIST_DIR="$(DIST_DIR)" CARGO="$(CARGO)" \
		CARGO_FLAGS="$(CARGO_FLAGS)" CARGO_TARGET_DIR="$(CARGO_TARGET_DIR)" \
		./scripts/release.sh release

clean-dist: ## Remove packaged release artifacts in $(DIST_DIR)
	rm -rf "$(DIST_DIR)"

clean: clean-dist ## Remove both $(DIST_DIR) and Cargo target/ build artifacts
	$(CARGO) clean
