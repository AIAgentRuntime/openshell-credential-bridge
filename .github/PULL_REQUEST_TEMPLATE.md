## Summary

Describe the change and link the related issue, if any.
Do not include credentials, tokens, JWTs, secret values, or unredacted logs or configuration.
For vulnerabilities, use [private reporting](https://github.com/AIAgentRuntime/openshell-credential-bridge/security/policy) instead of a public PR.

## Compatibility and security

Describe behavior or deployment changes, including OpenShell v0.1.11 compatibility,
read-only Vault access, authorization/owner binding, cache behavior, and logging.
Write `Not applicable` where appropriate. Explain migrations for breaking changes.

## Tests

List the exact commands run and their results. Start with the affected package and
its callers; note checks not run and why.

- [ ] Relevant regression tests added or updated for changed behavior.
- [ ] Applicable checks run: `make fmt-check`, `make check`, `make lint`, `make test`, `make test-integration`.
- [ ] Test data is synthetic; no production credentials or external production services used.

## Change checklist

- [ ] Scope stays read-only; no secret writes, plaintext persistence, or sensitive payload logging added.
- [ ] Compatibility and security effects are described above, including any breaking changes.
- [ ] User-facing documentation and `CHANGELOG.md` updated when applicable.
- [ ] Third-party licenses, provenance, and copyright notices preserved.
- [ ] PR title follows Conventional Commits; breaking changes are marked and explained.
