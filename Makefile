PACKAGES := ./internal/active ./internal/cache ./internal/config ./internal/crypto ./internal/driver ./internal/identity ./internal/kubejwt ./internal/tenants ./internal/observe ./internal/server ./internal/storage/gormstore ./internal/vault
MODULE := github.com/AIAgentRuntime/openshell-credential-bridge
PROTO_MAP := credential_driver:credentials datamodel:datamodel extension:extension openshell:openshell options:options sandbox:sandbox
VERSION ?= $(shell cat VERSION)
LDFLAGS := -s -w -X $(MODULE)/internal/driver.Version=$(VERSION)

.PHONY: build check check-openshell-proto lint fmt fmt-check security release-check test test-integration generate chart-check broker-check
build:
	CGO_ENABLED=1 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/openshell-credential-bridge ./cmd/driver
check: check-openshell-proto
	go vet ./cmd/driver $(PACKAGES)
check-openshell-proto:
	bash scripts/check-openshell-proto.sh
lint:
	golangci-lint run ./cmd/driver $(PACKAGES)
fmt:
	gofmt -w cmd internal tests gen
fmt-check:
	@test -z "$$(gofmt -l cmd internal tests gen)" || { gofmt -l cmd internal tests gen; exit 1; }
security:
	govulncheck ./cmd/driver $(PACKAGES)
release-check:
	bash scripts/check-release.sh
test:
	go test -race -count=1 ./cmd/driver $(PACKAGES)
test-integration:
	go test -race -count=1 -tags=integration ./internal/storage/gormstore ./tests
generate:
	protoc -I proto --go_out=. --go_opt=module=$(MODULE) --go-grpc_out=. --go-grpc_opt=module=$(MODULE) $(foreach pair,$(PROTO_MAP),--go_opt=M$(word 1,$(subst :, ,$(pair))).proto=$(MODULE)/gen/$(word 2,$(subst :, ,$(pair)))/v1 --go-grpc_opt=M$(word 1,$(subst :, ,$(pair))).proto=$(MODULE)/gen/$(word 2,$(subst :, ,$(pair)))/v1) proto/*.proto
broker-check:
	go test -race -count=1 ./internal/active ./internal/config ./internal/kubejwt ./internal/tenants ./internal/vault ./internal/driver
	bash scripts/test-broker-chart.sh
chart-check:
	@for example in charts/openshell-credential-bridge/examples/*-values.yaml; do \
		[ "$$example" = charts/openshell-credential-bridge/examples/openshell-values.yaml ] && continue; \
		helm lint charts/openshell-credential-bridge -f "$$example" >/dev/null || exit 1; \
		helm template t charts/openshell-credential-bridge -f "$$example" >/dev/null || exit 1; \
		helm template t charts/openshell-credential-bridge -f "$$example" --set render.gatewayPatch=true >/dev/null || exit 1; \
	done
	bash scripts/test-broker-chart.sh
	bash -n charts/openshell-credential-bridge/post-renderer/inject-sidecar.sh
