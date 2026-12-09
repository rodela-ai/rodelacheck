BINARY := rodelacheck
VERSION ?= dev
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X github.com/rodela-ai/rodelacheck/internal/version.Version=$(VERSION) \
	-X github.com/rodela-ai/rodelacheck/internal/version.Commit=$(COMMIT) \
	-X github.com/rodela-ai/rodelacheck/internal/version.Date=$(DATE)

.PHONY: build test vet fmt clean release-snapshot

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/rodelacheck

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './.opencode/*')

clean:
	rm -rf bin dist

release-snapshot:
	goreleaser release --snapshot --clean
