.PHONY: spec-sync fmt verify-lean verify-proof-tree vet go-test test conformance build

spec-sync:
	axiloom spec sync --commit

fmt:
	gofmt -w cmd internal
	cargo fmt --all

verify-lean:
	./scripts/verify-lean.sh

verify-proof-tree:
	./scripts/verify-proof-tree.sh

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
