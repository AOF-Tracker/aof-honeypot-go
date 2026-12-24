FLAGS = -trimpath -ldflags="-s -w"
.PHONY: build linux release test check container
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
# The installer carries the hash of each binary, so it installs only this build.
release: linux
	case "$(VERSION)" in v[0-9]*) ;; *) echo "Set VERSION, for example v1.0.0" >&2; exit 1 ;; esac
	rm -rf dist/release && mkdir -p dist/release
	cp dist/aof-linux-amd64 dist/aof-linux-arm64 dist/release/
	sed -e 's/@VERSION@/$(VERSION)/' $(foreach a,amd64 arm64,-e "s/@SHA256_$(a)@/$$(openssl dgst -sha256 -r dist/aof-linux-$(a) | cut -c1-64)/") install.sh > dist/release/install.sh
	cd dist/release && openssl dgst -sha256 -r aof-linux-amd64 aof-linux-arm64 install.sh | sed 's/ \*/  /' > SHA256SUMS
container: linux
	docker build -t aof:local .
check: test build
	node tests/browser.mjs
