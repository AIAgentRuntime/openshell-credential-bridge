PACKAGES := ./internal/cache ./internal/config ./internal/crypto ./internal/driver ./internal/identity ./internal/kubejwt ./internal/tenants ./internal/observe ./internal/server ./internal/storage/gormstore ./internal/vault
MODULE := github.com/AIAgentRuntime/openshell-credential-bridge
PROTO_MAP := credential_driver:credentials datamodel:datamodel extension:extension openshell:openshell options:options sandbox:sandbox
VERSION ?= $(shell cat VERSION)
LDFLAGS := -s -w -X $(MODULE)/internal/driver.Version=$(VERSION)

.PHONY: build check check-openshell-proto lint fmt fmt-check security release-check test test-integration generate chart-check broker-check
build:
	CGO_ENABLED=1 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/openshell-credential-bridge ./cmd/driver
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/ocbctl ./cmd/ocbctl
check: check-openshell-proto
	go vet ./cmd/driver ./cmd/ocbctl $(PACKAGES)
check-openshell-proto:
	bash scripts/check-openshell-proto.sh
lint:
	golangci-lint run ./cmd/driver ./cmd/ocbctl $(PACKAGES)
fmt:
	gofmt -w cmd internal tests gen
fmt-check:
	@test -z "$$(gofmt -l cmd internal tests gen)" || { gofmt -l cmd internal tests gen; exit 1; }
security:
	govulncheck ./cmd/driver ./cmd/ocbctl $(PACKAGES)
release-check:
	bash scripts/check-release.sh
test:
	go test -race -count=1 ./cmd/driver ./cmd/ocbctl $(PACKAGES)
test-integration:
	go test -race -count=1 -tags=integration ./internal/storage/gormstore ./tests
generate:
	protoc -I proto --go_out=. --go_opt=module=$(MODULE) --go-grpc_out=. --go-grpc_opt=module=$(MODULE) $(foreach pair,$(PROTO_MAP),--go_opt=M$(word 1,$(subst :, ,$(pair))).proto=$(MODULE)/gen/$(word 2,$(subst :, ,$(pair)))/v1 --go-grpc_opt=M$(word 1,$(subst :, ,$(pair))).proto=$(MODULE)/gen/$(word 2,$(subst :, ,$(pair)))/v1) proto/*.proto
broker-check:
	go test -race -count=1 ./internal/config ./internal/kubejwt ./internal/tenants ./internal/vault ./internal/driver
	bash scripts/test-broker-chart.sh
chart-check:
	@# The Gateway chart's own values (examples/openshell-values.yaml) are not
	@# Bridge values, so lint them separately from the Bridge chart.
	@for example in charts/openshell-credential-bridge/examples/*-values.yaml; do \
		[ "$$example" = charts/openshell-credential-bridge/examples/openshell-values.yaml ] && continue; \
		helm lint charts/openshell-credential-bridge -f "$$example" >/dev/null || exit 1; \
		helm template t charts/openshell-credential-bridge -f "$$example" >/dev/null || exit 1; \
		helm template t charts/openshell-credential-bridge -f "$$example" --set render.gatewayPatch=true >/dev/null || exit 1; \
	done
	helm lint charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/bridge-values.yaml
	helm lint charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/files-csi-values.yaml
	helm lint charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/files-vault-agent-values.yaml
	helm lint charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/postgres-values.yaml
	helm lint charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/workspace-identities-values.yaml
	helm lint charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-values.yaml
	helm lint charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-files-values.yaml
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/bridge-values.yaml --show-only templates/configmap.yaml | grep -q '^  credential-bridge.yaml:'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-values.yaml --show-only templates/configmap.yaml | grep -q 'enabled: true'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-values.yaml --show-only templates/configmap.yaml | grep -q 'providerPollInterval: "60s"'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-values.yaml --set privateKeyJWT.providerPollInterval=15s --show-only templates/configmap.yaml | grep -q 'providerPollInterval: "15s"'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-values.yaml --set privateKeyJWT.providerPollInterval=15 --show-only templates/configmap.yaml 2>&1 | grep -q 'providerPollInterval'
	@set +e; \
	output=$$(helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-values.yaml --set privateKeyJWT.providerPollIntervall=15s --show-only templates/configmap.yaml 2>&1); \
	status=$$?; \
	if [ "$$status" -eq 0 ]; then \
		echo 'expected unknown privateKeyJWT field to be rejected' >&2; \
		printf '%s\n' "$$output" >&2; \
		exit 1; \
	fi; \
	case "$$output" in \
		*providerPollIntervall*) ;; \
		*) echo 'schema rejection did not identify providerPollIntervall' >&2; printf '%s\n' "$$output" >&2; exit 1 ;; \
	esac
	@set +e; \
	output=$$(helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/bridge-values.yaml --set typoTopLevel=1 2>&1); \
	status=$$?; \
	if [ "$$status" -eq 0 ] || ! printf '%s\n' "$$output" | grep -q 'typoTopLevel'; then \
		echo 'expected unknown top-level value typoTopLevel to be rejected' >&2; printf '%s\n' "$$output" >&2; exit 1; \
	fi; \
	output=$$(helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/bridge-values.yaml --set tenant.mappings=[] 2>&1); \
	status=$$?; \
	if [ "$$status" -eq 0 ] || ! printf '%s\n' "$$output" | grep -q 'mappings'; then \
		echo 'expected removed tenant.mappings to be rejected' >&2; printf '%s\n' "$$output" >&2; exit 1; \
	fi
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/vault-inject-values.yaml --show-only templates/configmap.yaml | grep -q 'vaultInject:'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/vault-inject-values.yaml --show-only templates/configmap.yaml | grep -q 'target: "https://127.0.0.1:8080"'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/vault-inject-values.yaml --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml | grep -q 'mountPath: "/run/secrets/gateway"'
	! helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/bridge-values.yaml --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml | grep -q 'credential-bridge-gateway-client-tls'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/vault-inject-values.yaml --set gatewayClient.existingSecret= --show-only templates/configmap.yaml 2>&1 | grep -q 'gatewayClient.existingSecret'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-files-values.yaml --show-only templates/configmap.yaml | grep -q 'backend: files'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-values.yaml --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml | grep -q 'secretName: "openshell-credential-bridge-operator-tls"'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-values.yaml --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml | grep -q -- '--probe-socket'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-values.yaml --show-only templates/configmap.yaml | grep -q 'clientCertFile: "/run/secrets/gateway/tls.crt"'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-values.yaml --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml | grep -q 'mountPath: "/run/secrets/gateway"'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-values.yaml --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml | grep -c '^kind: Deployment$$' | grep -q '^1$$'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-values.yaml --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml | grep -c '^kind: StatefulSet$$' | grep -q '^1$$'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-values.yaml --set gatewayClient.serverCA.existingConfigMap=openshell-gateway-server-ca --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml | grep -q 'name: credential-bridge-gateway-server-ca'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-values.yaml --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml | grep -A8 'secretName: "openshell-credential-bridge-operator-tls"' | grep -c 'key: "ca.crt"' | grep -q '^2$$'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-values.yaml --set gatewayClient.serverCA.existingSecret=openshell-gateway-server-ca --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml | grep -A8 'secretName: "openshell-credential-bridge-operator-tls"' | grep -c 'key: "ca.crt"' | grep -q '^0$$'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-values.yaml --set gatewayClient.serverCA.existingConfigMap=openshell-gateway-server-ca --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml | grep -A8 'secretName: "openshell-credential-bridge-operator-tls"' | grep -c 'key: "ca.crt"' | grep -q '^0$$'
	! helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-values.yaml --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml | grep -A3 'name: credential-bridge-gateway-client-tls' | grep -q 'subPath'
	! helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/bridge-values.yaml --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml | grep -q 'credential-bridge-gateway-client-tls'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/privatejwt-values.yaml --set gatewayClient.existingSecret= --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml 2>&1 | grep -q 'gatewayClient.existingSecret'
	! helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/bridge-values.yaml --show-only templates/configmap.yaml | grep -q '^    reader:'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/files-csi-values.yaml --show-only templates/configmap.yaml | grep -q '^    reader:'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/workspace-identities-values.yaml --show-only templates/configmap.yaml | grep -Eq '^[[:space:]]+("tenant-a"|tenant-a): "tenant-a-openshell"$$'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/bridge-values.yaml --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml >/dev/null
	@# The sidecar (uid/gid 65532) can only read Secret and ConfigMap volumes the
	@# kubelet has chgrped for its group, so the patched Pod must always carry an fsGroup.
	@for example in charts/openshell-credential-bridge/examples/bridge-values.yaml \
		charts/openshell-credential-bridge/examples/files-csi-values.yaml \
		charts/openshell-credential-bridge/examples/postgres-values.yaml; do \
		helm template bridge charts/openshell-credential-bridge -f "$$example" \
			--set render.gatewayPatch=true --show-only templates/gateway-patch.yaml \
			| grep -q 'fsGroup: 65532' || exit 1; \
	done
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/bridge-values.yaml --set storage.initialize=true --show-only templates/init-storage-job.yaml >/dev/null
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/bridge-values.yaml --set storage.persistence.storageClass=fast-ssd --show-only templates/pvc.yaml | grep -q 'storageClassName: "fast-ssd"'
	helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/bridge-values.yaml --set storage.existingClaim=tenant-a-bridge-data --show-only templates/pvc.yaml 2>&1 | grep -q 'could not find template'
	! helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/postgres-values.yaml --set storage.initialize=true | grep -q 'kind: PersistentVolumeClaim'
	! helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/postgres-values.yaml --set render.gatewayPatch=true | grep -q 'mountPath: /data'
	! helm template bridge charts/openshell-credential-bridge -f charts/openshell-credential-bridge/examples/files-csi-values.yaml --set storage.initialize=true --show-only templates/init-storage-job.yaml | grep -Eq 'credential-files|secrets-store.csi'
	bash -n charts/openshell-credential-bridge/post-renderer/inject-sidecar.sh
