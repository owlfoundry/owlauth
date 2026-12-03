# CLI and agent integrations

Choose the operator surface that fits the task:

- **Control Console (`/console/`):** Interactive browser workflows and sensitive one-time secret creation (see [Hosted UI & Control Console](web-surfaces.md)).
- **`owlauth` CLI:** Scripted administration, CI automation, and terminal workflows with discovery pinning.
- **Remote Control MCP:** Optional Streamable HTTP endpoint for agents that require deployment-wide Control authority.

## Install the CLI

macOS and Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/owlfoundry/owlauth/main/scripts/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/owlfoundry/owlauth/main/scripts/install.ps1 | iex
```

Or build from source with `cargo install owlauth-cli`. See the [CLI README](https://github.com/owlfoundry/owlauth/blob/main/crates/owlauth-cli/README.md) for checksum verification, version pinning, and self-update details.

## Pin a deployment and run commands

Preview discovery first, verify the deployment identity, then pin with `--yes`:

```sh
owlauth profile add production --endpoint https://control.example.com
owlauth profile add production --endpoint https://control.example.com --yes
# Supply OWLAUTH_CONTROL_API_KEY via your secret manager or environment.
owlauth --profile production system
owlauth --profile production project list --limit 25
```

Profiles store only the pinned deployment identity and credential environment variable name (`OWLAUTH_CONTROL_API_KEY` by default, override with `--credential-env NAME`). Every remote call checks the pin before reading or sending the key.

- Output is one JSON object on stdout with diagnostics on stderr.
- Paginated lists accept `--cursor` and `--limit`; revision-checked updates take `--expected-revision`.
- Pass secrets via `--client-secret-env NAME` / `--client-secret-stdin` (providers) or `--password-env NAME` / `--password-stdin` (SMTP).
- Pass `--idempotency-key` on eligible mutations (server-key creation, webhook creation/rotation, identity mutation creation).
- Run `owlauth <group> <command> --help` for exact flags on any operation.

## Remote Control MCP

Enable MCP on Control with `OWLAUTH_CONTROL_MCP_ENABLED=true`, then read `GET /.well-known/owlauth` to discover `mcp_url` (`/mcp` on Control). Configure your MCP client for **Streamable HTTP** with `Authorization: Bearer <OWLAUTH_CONTROL_API_KEY>` (Control MCP runs remotely on the Control listener, not as a local `stdio` process).

MCP exposes the reviewed Control operation catalog with the same authorization, revision, and idempotency rules. Keep secret-bearing operations (provider secrets, SMTP passwords, server keys, webhook secrets) in the Control Console or direct CLI workflows when an agent does not need raw secret values in context.
