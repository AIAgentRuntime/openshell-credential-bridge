# Contributing

Contributions are welcome. Follow the [code of conduct](CODE_OF_CONDUCT.md).
Report vulnerabilities privately using [SECURITY.md](SECURITY.md), not public issues.
Never include real credentials, Vault tokens, projected service-account JWTs,
secret values, or unredacted configuration and logs in issues or pull requests.

## Development

Use Go 1.26.11 or a later Go 1.26 patch release and GNU Make. The minimum
patch includes standard-library vulnerability fixes required by `make security`.
Builds and race-enabled checks require a working C compiler (CGO).
The generated protobuf bindings are checked in; `protoc` is not needed for a normal build.

```sh
git clone https://github.com/AIAgentRuntime/openshell-credential-bridge.git
cd openshell-credential-bridge
make build
```

Install the analysis tools used by CI (ensure `$(go env GOPATH)/bin` is on `PATH`):

```sh
go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.12.2
go install golang.org/x/vuln/cmd/govulncheck@v1.1.4
```

Use `gofmt` on changed Go files. Start with tests for the affected package and its
callers, for example:

```sh
go test -race -count=1 ./internal/driver
# Narrow further while iterating:
go test -race -count=1 ./internal/driver -run '^TestName$'
```

Replace `TestName` with an existing test relevant to your change. Before submitting,
run the applicable checks and record the commands and results in the pull request:

```sh
make fmt-check
make check
make lint
make test
make test-integration
make security
make chart-check
make broker-check
```

`make test-integration` uses a local HTTP Vault fixture with real Unix-socket/gRPC
transport. It does not require production Vault credentials and does not establish
compatibility with a live Vault, Kubernetes, or OpenShell Gateway deployment.
See the [Helm guide](charts/openshell-credential-bridge/README.md) and [live acceptance tests](docs/broker-acceptance.md).
To regenerate the Go bindings, install `protoc`, `protoc-gen-go` and `protoc-gen-go-grpc`, then run `make generate`. See [protocol provenance](proto/UPSTREAM). Protocol changes must account for OpenShell v0.1.11 and
preserve upstream provenance and copyright notices.

## Scope and review

- Keep changes focused; discuss substantial behavior changes in an issue first.
- Preserve read-only Vault KV v2 access. Do not add secret writes, plaintext
  persistence, broader Vault privileges, or logging of sensitive payloads.
- Use synthetic credentials and isolated fixtures in tests. Include regression
  coverage for changed behavior, including authorization and failure boundaries.
- Describe user-visible changes, compatibility effects, and any deployment changes.
  Update the README and the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md)
  when applicable.
- Submit a pull request with test results and note checks not run and why. Maintainers
  may request changes before merging.

## Commits, versions, and licensing

Use [Conventional Commits](https://www.conventionalcommits.org/), for example
`fix(cache): reject expired values during a Vault outage` or
`feat(driver): add a supported capability`. Mark breaking changes with `!` or a
`BREAKING CHANGE:` footer and explain the migration.

Versions follow [Semantic Versioning](https://semver.org/). The root `VERSION` file
is the release version source of truth; it is not an announcement of a published release. Maintainers coordinate version changes,
changelog release entries, and matching `v<version>` tags. Do not push a release
tag as part of an ordinary contribution.

Contributions are accepted under the repository's [Apache-2.0 license](LICENSE).
Preserve third-party notices in [NOTICE](NOTICE) and vendored files.
