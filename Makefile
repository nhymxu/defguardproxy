export GO ?= go
export CGO_ENABLED = 0

TAG := $(shell git describe --always --tags --match 'v*' 2>/dev/null || echo dev)

.PHONY: all
all: defguardproxy

.PHONY: defguardproxy
defguardproxy:
	${GO} build -trimpath -ldflags "-s -w -X 'main.version=${TAG}'" ./cmd/defguardproxy

.PHONY: test
test:
	${GO} test -v ./...

.PHONY: clean
clean:
	${RM} defguardproxy
