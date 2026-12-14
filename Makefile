BINARY := bin/cloudsql-edge
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS := -s -w \
	-X github.com/aBITnav/cloudsql-edge/internal/version.Version=$(VERSION) \
	-X github.com/aBITnav/cloudsql-edge/internal/version.Commit=$(COMMIT) \
	-X github.com/aBITnav/cloudsql-edge/internal/version.BuildDate=$(DATE)

.PHONY: build test test-race vet dev token validate-config docker clean

build:
	@mkdir -p bin
	go build -trimpath -ldflags="$(LDFLAGS)" -o $(BINARY) ./cmd/cloudsql-edge

test:
	go test -count=1 ./...

test-race:
	go test -race -count=1 -coverprofile=coverage.out ./...

vet:
	go vet ./...

dev: build
	./$(BINARY) serve --engine=mock --allow-insecure-dev --addr=:8080

token: build
	./$(BINARY) token mint --secret="$${CLOUDSQL_EDGE_SIGNING_SECRET:-0123456789abcdef0123456789abcdef}" --sub=local-dev --json

validate-config: build
	./$(BINARY) validate-config --config=cloudsql-edge.example.yaml

docker:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg BUILD_DATE=$(DATE) -t cloudsql-edge:$(VERSION) .

clean:
	rm -rf bin coverage.out
