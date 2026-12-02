# CLI and agent integrations

Use the `owlauth` CLI for direct operator workflows and scripts. Use remote MCP only when an agent needs deployment-wide Control authority. Applications use the [Runtime SDKs](sdks.md), and customer backends use the [Server API](architecture.md).

## CLI: pin the deployment before sending a key

```sh
owlauth profile add production --endpoint https://control.example.com
owlauth profile add production --endpoint https://control.example.com --yes
# Inject OWLAUTH_CONTROL_API_KEY from your secret manager.
owlauth --profile production system
owlauth --profile production project list --limit 25
```

Review the discovery preview before confirming. A profile stores the deployment pin and credential variable name, not the key. Use `--credential-env NAME` to select a different variable. Each remote call checks the pin before reading or sending the key. Use `profile rebind` only for an intentional deployment identity change. HTTP is allowed only on loopback.

The CLI writes one JSON value to stdout and diagnostics to stderr. Lists accept `--cursor` and `--limit`; revision-checked updates take `--expected-revision`. Use `--client-secret-env NAME` or `--client-secret-stdin` for provider secrets and `--password-env NAME` or `--password-stdin` for SMTP passwords. Use `--help` on the actual subcommand to check its flags.

Capture one-time results directly into an approved secret workflow. Use `--idempotency-key` for eligible mutations, including server-key creation, webhook creation and secret rotation, and identity mutation intent creation. Replaying an accepted request does not disclose its original one-time result.

## Remote Control MCP

Set `OWLAUTH_CONTROL_MCP_ENABLED=true` on Control, then read `GET /.well-known/owlauth` to obtain `mcp_url` (normally `/mcp` on Control). Configure the client for Streamable HTTP, with `Authorization: Bearer` and the Control operator key supplied through secure client configuration. It is not a local `stdio` process. The OwlAuth plugin supplies guidance, not an MCP transport or credentials.

MCP adapts the Control operation inventory and enforces the same authorization, revision, and idempotency rules. Tool calls may contain secrets and successful calls may return credentials once. Keep such operations in direct operator workflows when the agent does not need to see those values. Seek explicit operator approval before changing deployments or making destructive changes.
