#!/usr/bin/env bash
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
version="$(cat "$root/VERSION")"
tag="${RELEASE_TAG:?Set RELEASE_TAG to the Git release tag (for example v0.1.0)}"
semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(alpha|beta|rc)(\.(0|[1-9][0-9]*))?)?$'

if [[ ! "$version" =~ $semver ]]; then
  printf 'VERSION must be stable SemVer or an alpha/beta/rc prerelease, without leading zeros: %s\n' "$version" >&2
  exit 1
fi
if [[ "$tag" != "v$version" ]]; then
  printf 'Release tag %s does not match VERSION (expected v%s)\n' "$tag" "$version" >&2
  exit 1
fi
# The chart uses its appVersion as the default image tag.
chart="$root/charts/openshell-credential-bridge/Chart.yaml"
app_version="$(awk '$1 == "appVersion:" {gsub(/"/, "", $2); print $2}' "$chart")"
if [[ "$app_version" != "$version" ]]; then
  printf 'Chart appVersion %s does not match VERSION (%s)\n' "$app_version" "$version" >&2
  exit 1
fi
printf 'Validated release %s\n' "$tag"
