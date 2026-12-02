.PHONY: fmt vet test build spec-sync

BINARY ?= .temp/bin/haligward-lease

fmt:
	gofmt -w cmd internal

vet:
	go vet ./...

test:
	CGO_ENABLED=1 go test -race -count=1 ./...

build:
	mkdir -p $(dir $(BINARY))
	go build -o $(BINARY) ./cmd/haligward-lease

spec-sync:
	axiloom spec sync --commit
