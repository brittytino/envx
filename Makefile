.PHONY: build test run docker release

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o envx .

test:
	go vet ./... && go test ./...

run: build
	ENVX_DATA_DIR=./data ./envx server

docker:
	docker build -t envx .

# Cross-compiled binaries (server + CLI are the same binary) into ./dist
release:
	./scripts/release.sh
