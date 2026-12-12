RUST_TEST ?= rust-test
REMOTE ?=
WORKER_MANIFEST ?=
WORKER_SHA ?=
REV ?=
RUST_TEST_TIMEOUT ?= 600
PROOF_TREE_FLAGS ?= --strict-fspec --strict-shell-seam

.PHONY: spec-sync fmt lint test prop security miri proof proof-tree verify-proof-tree \
	verify-lean verify-all proof-attest proof-compare vet go-test build conformance

spec-sync:
	axiloom spec sync --commit

fmt:
	gofmt -w cmd internal && cargo fmt --all

# Quote paths and values that are passed as single shell arguments.
shell-quote = '$(subst ','"'"',$(1))'
worker-pin = $(if $(strip $(WORKER_MANIFEST)),--worker-manifest $(call shell-quote,$(WORKER_MANIFEST)),--worker-sha256 $(if $(strip $(WORKER_SHA)),$(call shell-quote,$(WORKER_SHA)),"$$worker_sha"))

define check-rev
rev=$(call shell-quote,$(REV)); \
	case "$$rev" in *[!0123456789abcdefABCDEF]*) exit 1 ;; esac; \
	case "$${#rev}" in 40|64) printf yes ;; esac
endef

define run-rust-test
$(if $(strip $(REMOTE)),,$(error REMOTE is required for $@. Set REMOTE to an SSH build host))
$(if $(or $(strip $(REV)),$(filter proof-attest proof-compare,$@)),$(if $(shell $(check-rev)),,$(error REV must be a full 40- or 64-hex commit OID for $@)))
$(if $(strip $(WORKER_MANIFEST)$(WORKER_SHA)),,worker_sha=$$($(call shell-quote,$(RUST_TEST)) proof-tree --print-verifier-sha256) || exit $$?;) \
	$(call shell-quote,$(RUST_TEST)) --project . --remote $(call shell-quote,$(REMOTE)) \
	$(worker-pin)$(if $(strip $(REV)), --rev $(call shell-quote,$(REV))) \
	--timeout $(call shell-quote,$(RUST_TEST_TIMEOUT)) --format compact $(1)
endef

lint test prop security miri proof:
	$(call run-rust-test,$@)

proof-tree:
	$(call run-rust-test,proof-tree $(PROOF_TREE_FLAGS))

verify-lean: proof

verify-proof-tree: proof-tree

verify-all: lint security prop miri test proof verify-proof-tree

proof-attest:
	$(call run-rust-test,proof-tree $(PROOF_TREE_FLAGS) --write-attestation lean/proof-attestation.json)

proof-compare:
	$(call run-rust-test,proof-tree $(PROOF_TREE_FLAGS) --compare-attestation lean/proof-attestation.json)

vet: lint
	go vet ./...

go-test:
	go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...

conformance: test

build:
	go build ./... && cargo build --release --bins
