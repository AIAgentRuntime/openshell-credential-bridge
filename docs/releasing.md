# Releasing

Two workflows publish to `docker.io/laiks/openshell-credential-bridge`:

- **Publish** (`.github/workflows/publish.yml`) runs on every push to `main` and
  pushes `:main` plus an immutable `:sha-<commit>` tag. It runs the same checks gate
  as a release. Only a push to `main` publishes, never a pull request, so registry
  credentials never meet code from a fork.
- **Release** (`.github/workflows/release.yml`) runs on protected `v*` tags and
  publishes a signed immutable version, as described below.

Neither publishes standalone binaries or a `latest` tag.

## Set up GitHub

1. Protect `main` with required reviews and CI checks. Add a `v*` tag ruleset that allows release managers to create tags but prevents replacing or deleting them.
2. Create a protected `release` environment restricted to `v*` tags. Require trusted reviewers, prevent self-review, and disable bypass where supported. Reviewers check the tagged commit, successful checks and exported artifact before approval.
3. Keep the default workflow token read-only. Only the protected publish job requests `id-token: write` for Sigstore. It authenticates to Docker Hub with the `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` secrets, which are never exposed to the build job. Set them as repository secrets so the Publish workflow can read them; the Release workflow reads the same secrets, or `release` environment secrets if you prefer to scope them there. Use a Docker Hub access token limited to Read & Write on `laiks/openshell-credential-bridge`, not the account password. Create the repository on Docker Hub beforehand and set its visibility deliberately; a private repository requires image-pull credentials in Kubernetes.

## Tag and approve

Update `VERSION`, the chart `appVersion`, and the changelog in a reviewed PR. Update the chart version as appropriate. `VERSION` accepts stable SemVer or `alpha`, `beta`, and `rc` prereleases with an optional numeric suffix. After merging, use the reviewed commit:

```sh
version="$(cat VERSION)"
RELEASE_TAG="v$version" make release-check
make fmt-check check lint test test-integration build security chart-check
git tag -a "v$version" -m "Release v$version"
git push origin "refs/tags/v$version"
```

CI builds a glibc-compatible CGO image for `linux/amd64` and `linux/arm64`, with SBOM and provenance. The build job has no publish credentials and exports an OCI archive. Approve the protected publish job after checking the artifact. That job has no source checkout: it verifies the archive and image index, copies the exact archive to Docker Hub without changing digests, and signs and verifies the published index. The workflow refuses to replace a version tag with a different digest. Restrict other publishing identities on the repository to avoid races. Public Sigstore records include the repository and workflow identity.

## Verify and pin

Use the published index digest from the workflow summary:

```sh
image=docker.io/laiks/openshell-credential-bridge
version="$(cat VERSION)"
# Set digest to the sha256:... value from the publish summary.
cosign verify \
  --certificate-identity "https://github.com/AIAgentRuntime/openshell-credential-bridge/.github/workflows/release.yml@refs/tags/v$version" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$image@$digest"
docker buildx imagetools inspect "$image@$digest"
```

Pin the image by digest rather than relying on a tag. To inspect the handoff without publishing, download the `release-image` artifact before approval and use `skopeo inspect --raw oci-archive:image.tar`. Compare the archive and index hashes with the build summary.

If publication or signing fails, re-run only the publish job while the original artifact is retained (seven days). If the artifact expired or a different image needs to be built, use a new version; do not move an existing release tag. For an application rollback, use a previously verified digest compatible with the tenant database, not an older or unrelated storage owner.
