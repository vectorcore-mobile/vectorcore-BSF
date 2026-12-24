VERSION ?= 0.1.0
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS = -X main.version=$(VERSION) -X main.buildDate=$(BUILD_DATE)
FUZZTIME ?= 30s

.PHONY: build test fuzz clean

build:
	mkdir -p bin
	go build -ldflags "$(LDFLAGS)" -o bin/bsf ./cmd/bsf

test:
	@test -z "$$(gofmt -l api cmd internal)" || (gofmt -l api cmd internal; exit 1)
	go vet ./...
	go test -race ./...

fuzz:
	go test -run xxx -fuzz FuzzParse -fuzztime $(FUZZTIME) ./internal/digest
	go test -run xxx -fuzz FuzzParse -fuzztime $(FUZZTIME) ./internal/guss
	go test -run xxx -fuzz FuzzReadMAA -fuzztime $(FUZZTIME) ./internal/zh
	go test -run xxx -fuzz FuzzUb -fuzztime $(FUZZTIME) ./internal/bsf
	go test -run xxx -fuzz FuzzBIR -fuzztime $(FUZZTIME) ./internal/bsf

clean:
	rm -rf bin
