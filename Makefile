.PHONY: spec-sync fmt verify-lean verify-proof-tree vet go-test test conformance build

spec-sync:
	axiloom spec sync --commit

fmt:
	gofmt -w cmd internal
	cargo fmt --all

verify-lean:
	./scripts/verify-lean.sh

PROOF_TREE_REMOTE ?=
VERIFY_PROOF_TREE_FLAGS ?= --strict-fspec --strict-shell-seam

verify-proof-tree:
	./scripts/verify-proof-tree.sh $(if $(PROOF_TREE_REMOTE),--remote $(PROOF_TREE_REMOTE)) $(VERIFY_PROOF_TREE_FLAGS)

vet:
	go vet ./...
	cargo clippy --workspace --all-targets -- -D warnings

go-test:
	go vet ./...
	CGO_ENABLED=1 go test -race -count=1 ./...

test: go-test
	cargo test --workspace --all-targets --no-fail-fast
	cargo test --workspace --doc

conformance:
	cargo build --bins
	cargo test -p haligward-lease-conformance --all-targets -- --nocapture

build:
	go build ./...
	cargo build --release --bins
