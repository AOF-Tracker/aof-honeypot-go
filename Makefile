FLAGS = -trimpath -ldflags="-s -w"
.PHONY: build linux test check worker client container
test:
	go vet ./...
	go test -race ./...
build:
	mkdir -p dist
	CGO_ENABLED=0 go build $(FLAGS) -o dist/aof ./cmd/aof
linux:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(FLAGS) -o dist/aof-linux-amd64 ./cmd/aof
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(FLAGS) -o dist/aof-linux-arm64 ./cmd/aof
container: linux
	docker build -t aof:local .
check: test build
	node tests/browser.mjs
