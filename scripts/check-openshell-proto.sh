#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

check_hash() {
  local path=$1
  local expected=$2
  local actual
  actual=$(hash_file "$path")
  if [[ "$actual" != "$expected" ]]; then
    printf 'OpenShell proto drift: %s has SHA256 %s, want %s\n' "$path" "$actual" "$expected" >&2
    exit 1
  fi
}

check_hash proto/datamodel.proto e50bd875a760f54b80269c65ee47984cae424fb623b7f59551ba62550c23e70b
check_hash proto/options.proto 8c14e8f255529165527e8e5a38068c965ad851db303f1926ed50ab184cbde65d
check_hash proto/openshell.proto a313526fa061406afa0910dc9c9ef8ec2ad05d381c3de915d43d7be5b48adcc1
check_hash proto/sandbox.proto b16aca95bb9f8d3fe1a70ff0b7f95269b926f93187401fa231309364e0152806
check_hash licenses/OpenShell-Apache-2.0.txt d07c0367e2861e7fe70fa1b679f879f4fa2f9138ade4457d44ecf8b2e135bb45

for path in \
  gen/openshell/v1/openshell.pb.go \
  gen/openshell/v1/openshell_grpc.pb.go \
  gen/sandbox/v1/sandbox.pb.go; do
  test -s "$path"
done

grep -q 'protoc-gen-go v1.36.5' gen/openshell/v1/openshell.pb.go
grep -q 'protoc-gen-go-grpc v1.5.1' gen/openshell/v1/openshell_grpc.pb.go
grep -q 'NewOpenShellClient' gen/openshell/v1/openshell_grpc.pb.go
grep -q 'OpenShell_UpdateProvider_FullMethodName' gen/openshell/v1/openshell_grpc.pb.go
grep -q 'type UpdateProviderRequest struct' gen/openshell/v1/openshell.pb.go

go test ./gen/openshell/v1 ./gen/sandbox/v1
