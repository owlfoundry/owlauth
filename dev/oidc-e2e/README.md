# Real upstream OIDC end-to-end fixture

Run this opt-in test with Docker Engine and Compose v2, a locally mounted Docker daemon, Python 3.11+, OpenSSL 3, and a Linux `owlauth-server` executable compatible with Ubuntu 24.04 (same CPU architecture as the Docker engine). The first run pulls the pinned container images. No Python packages, public DNS, system trust-store changes, or existing database are required.

From the repository root:

```sh
cargo build --locked -p owlauth-server
python3 dev/oidc-e2e/run.py --binary target/debug/owlauth-server
```

To exercise the upstream IdPs without building OwlAuth, or select a single provider:

```sh
python3 dev/oidc-e2e/run.py --providers-only
python3 dev/oidc-e2e/run.py --binary target/debug/owlauth-server --provider authelia
```

| Provider | Image version | ID token | Token endpoint authentication |
| --- | --- | --- | --- |
| Keycloak | 26.8.2 | RS256 | `client_secret_basic` |
| Authelia | 4.39.28 | ES256 | `client_secret_post` |
| Dex | 2.44.0 | RS256 | `client_secret_basic` |

Each provider runs its own authorization-code login with a disposable account. The standalone probe verifies that the provider advertises S256, issues an ID token with the expected signing algorithm and nonce after a real code exchange, and returns a subject-matched verified email via UserInfo. The Authelia probe additionally checks that the name and both email claims are absent from the ID token and present in UserInfo. It does not print tokens, interaction state, or the account's profile values. This matrix exercises published S256 metadata; it does not claim omitted metadata coverage on these images.

The OwlAuth run creates a Project and registers each exact Project-specific callback at the upstream before it starts. It checks that preflight is denied without private egress permission, then allows only the fixture issuer origins and each provider's private `/32`. It creates and assigns each provider through Control, initiates login through Runtime, drives the real upstream login, submits the callback, exchanges the OwlAuth handoff using separate application PKCE, and checks the returned user's name and verified email. These are HTTP flows, not visual tests of the hosted UI. Account credentials, operator keys, and other fixture secrets are public test values and must not be used outside this harness.

The Docker project is `owlauth-oidc-e2e`. The runner fails rather than reusing an existing project, uses ephemeral loopback host ports, and shuts down its services, network, and volumes when it finishes. IdPs present certificates signed by a per-run local CA; the driver maps each real issuer host to its ephemeral host port without changing TLS hostname verification. OwlAuth uses authoritative DNS on the private Compose network and adds the fixture CA to its normal trust roots. If the process is forcibly killed before cleanup, inspect the named project and hidden `.run-*`/`.lock` paths in this directory before manually removing only that run's resources.
