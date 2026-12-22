BINARY := net-dns-forwarder
CMD := ./cmd/net-dns-forwarder
GOROOT_DIR := $(shell go env GOROOT)
WASM_EXEC := $(shell if [ -f "$(GOROOT_DIR)/lib/wasm/wasm_exec.js" ]; then echo "$(GOROOT_DIR)/lib/wasm/wasm_exec.js"; else echo "$(GOROOT_DIR)/misc/wasm/wasm_exec.js"; fi)

.PHONY: all build test lint demo build-pages clean

all: lint test build

build:
	@mkdir -p bin
	go build -trimpath -o bin/$(BINARY) $(CMD)

test:
	go test -race -v ./...

lint:
	@UNFORMATTED=$$(gofmt -l .); \
	if [ -n "$$UNFORMATTED" ]; then \
		echo "Unformatted Go files:"; \
		echo "$$UNFORMATTED"; \
		exit 1; \
	fi
	go vet ./...

demo:
	go run $(CMD) -demo

build-pages:
	@rm -rf dist && mkdir -p dist
	cp -R web/* dist/
	cp "$(WASM_EXEC)" dist/wasm_exec.js
	GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o dist/demo.wasm ./cmd/wasm-demo
	touch dist/.nojekyll

clean:
	rm -rf bin/ dist/ coverage.txt
