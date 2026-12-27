BINARY := oc-breakglass
INSTALL_PATH := /usr/local/bin/$(BINARY)
LDFLAGS := -s -w

.PHONY: all build build-linux-amd64 build-linux-arm64 test install

all: build

build:
	CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o $(BINARY) .

build-linux-amd64:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o $(BINARY)-linux-amd64 .

build-linux-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o $(BINARY)-linux-arm64 .

test:
	go test -v ./...

install: build
	install -m 0755 $(BINARY) $(INSTALL_PATH)
