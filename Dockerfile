# syntax=docker/dockerfile:1
# Build on the target architecture so CGO uses the matching C compiler.
# The Bookworm Go image includes GCC via buildpack-deps.
FROM golang:1.26-bookworm AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd/ cmd/
COPY internal/ internal/
COPY gen/ gen/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=1 go build -trimpath \
      -ldflags="-s -w -X github.com/AIAgentRuntime/openshell-credential-bridge/internal/driver.Version=${VERSION}" \
      -o /openshell-credential-bridge ./cmd/driver && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /ocbctl ./cmd/ocbctl

FROM debian:bookworm-slim
RUN apt-get update && apt-get install --yes --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="openshell-credential-bridge" \
      org.opencontainers.image.description="Vault KV v2 and encrypted SQLite credential bridge for OpenShell" \
      org.opencontainers.image.source="https://github.com/AIAgentRuntime/openshell-credential-bridge" \
      org.opencontainers.image.vendor="fourhu" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=build /openshell-credential-bridge /openshell-credential-bridge
# Tenant management CLI for operators; the runtime image has no curl.
COPY --from=build /ocbctl /ocbctl
COPY LICENSE NOTICE /licenses/
USER 65532:65532
ENTRYPOINT ["/openshell-credential-bridge"]
