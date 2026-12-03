#!/usr/bin/env bash
# Helm post-renderer: injects the Credential Bridge into the OpenShell Gateway Pod.
#
# Usage (Helm passes the rendered manifests on stdin):
#   helm upgrade --install openshell <openshell-chart> ... \
#     --post-renderer ./charts/openshell-credential-bridge/post-renderer/inject-sidecar.sh \
#     --post-renderer-args <bridge-release> --post-renderer-args <bridge-chart-dir> \
#     [--post-renderer-args <extra helm template args for the Bridge chart>]...
#
# Render the patch from the same values used to install the Bridge ConfigMaps.
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "usage: inject-sidecar.sh <bridge-release> <bridge-chart-dir> [helm template args...]" >&2
  exit 2
fi
release="$1"
chart="$2"
shift 2

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cat >"$tmp/all.yaml"
helm template "$release" "$chart" "$@" --set render.gatewayPatch=true \
  --show-only templates/gateway-patch.yaml >"$tmp/patch.yaml"

# One patch file per workload kind: kustomize rejects multi-document patches
# that carry a target selector.
awk -v dir="$tmp" '/^---$/ {n++; next} n {print > (dir "/patch-" n ".yaml")}' "$tmp/patch.yaml"
name="$(awk '/^  name:/ {print $2; exit}' "$tmp/patch-1.yaml")"
cat >"$tmp/kustomization.yaml" <<KUSTOMIZATION
resources:
  - all.yaml
patches:
  - path: patch-1.yaml
    target: {kind: Deployment, name: "$name"}
  - path: patch-2.yaml
    target: {kind: StatefulSet, name: "$name"}
KUSTOMIZATION

kubectl kustomize "$tmp" >"$tmp/out.yaml"
if [[ "$(grep -Ec '^[[:space:]]+(- )?name: credential-bridge$' "$tmp/out.yaml")" -ne 1 ]]; then
  echo "expected exactly one Gateway workload named '$name' to be patched" >&2
  exit 1
fi
cat "$tmp/out.yaml"
