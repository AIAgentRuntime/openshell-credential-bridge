# Security policy

## Reporting a vulnerability

Do not report vulnerabilities through public issues or pull requests. Use
[GitHub private vulnerability reporting](https://github.com/AIAgentRuntime/openshell-credential-bridge/security/advisories/new)
from this repository's **Security → Report a vulnerability** page.

**Maintainer setup:** private vulnerability reporting must be enabled in the
repository's GitHub security settings. This file does not enable the feature.

If the reporting page is unavailable, visit the
[repository](https://github.com/AIAgentRuntime/openshell-credential-bridge) and use a private
contact mechanism published on the [maintainer's GitHub profile](https://github.com/fourhu).
If no private contact is available, open an issue requesting a private reporting
channel only: do not include vulnerability details, exploit steps, logs, or secrets.
Do not assume that GitHub issues or Discussions are private.

Include the affected commit or driver version, OpenShell version (the current
compatibility target is v0.1.11), impact, and minimal reproduction steps using
synthetic data. Never send real credentials, Vault tokens, service-account JWTs,
secret values, or unredacted configuration, handles, references, or logs, even in
a private report. Coordinate any public disclosure with the maintainer after a
fix or mitigation is available. No response-time or remediation SLA is promised.

If a credential has already been exposed, revoke or rotate it through its issuer
and notify the relevant operator; deleting the posted text alone is not sufficient.

## Supported scope

The project is pre-1.0; `VERSION` is the source version, not an announcement of a published release;
see the changelog for releases. Reports against the current source are welcome.
There is no commitment to maintain older release branches.

Security-sensitive boundaries include read-only Vault KV v2 access, Kubernetes
Auth and Vault ACL handling, owner-bound credential handles, Unix-socket access,
strict cache expiry, SQLite encryption and key handling, and redacted logs. The
Bridge never writes to Vault and never persists values resolved from Vault.

Protocol compatibility with OpenShell v0.1.11 is not evidence of completed live
Gateway/Sandbox, Kubernetes, or Vault acceptance testing. Review the deployment
and isolation limitations in the [architecture guide](docs/design.md#security-boundaries) before use.
