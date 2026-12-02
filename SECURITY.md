# Security policy

OwlAuth is Beta. The v1 backend separates Runtime, Project-key Server API, and operator Control, and embeds the isolated Hosted Auth UI (`/auth/`) and Control Console (`/console/`). The Control CLI, optional remote Control MCP, and first-party Runtime SDKs use their respective boundaries. Operators own TLS, egress, database grants, monitoring, and tested PostgreSQL and key recovery.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Report it through [GitHub private vulnerability reporting](https://github.com/owlfoundry/owlauth/security/advisories/new).

Include when possible:

- the affected package, image, version, commit, or endpoint;
- reproduction steps or a minimal proof of concept;
- the expected and observed behavior;
- confidentiality, integrity, or availability impact;
- whether credentials, Project boundaries, Auth/Control endpoint and Runtime/Server API surface separation, token handling, update verification, or release artifacts are involved;
- any suggested mitigation or disclosure constraints.

Do not include real provider secrets, Project tokens, refresh tokens, Project server keys, management credentials, signing keys, user data, or other third-party secrets. Use synthetic values and redact logs before attaching them.

## Security model

See [Runtime authentication](spec/03-project-auth-flows-and-security-invariants.md), [operations and key lifecycle](spec/06-operations-configuration-and-security.md), [cross-plane consistency](spec/08-consistency-resilience-and-plane-separation.md), and the [Runtime SDK specification](sdks/spec/README.md). Passing repository tests does not certify a deployment.

## Supported versions

No OwlAuth version currently has a production support commitment. Published Beta packages and images remain pre-1.0, may change incompatibly with explicit release notes, and may receive fixes only through a newer release. A formal supported-version and disclosure policy will be published before a stable production release.
