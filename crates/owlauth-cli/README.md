# OwlAuth v1 Control CLI

`owlauth` administers a self-hosted OwlAuth deployment through its Control HTTP API. It needs the **Control operator API key**, not a Project server key or a Runtime credential.

## Connect

```sh
owlauth profile add production --endpoint https://control.example.com
owlauth profile add production --endpoint https://control.example.com --yes
# Inject OWLAUTH_CONTROL_API_KEY from your secret manager before running remote commands.
owlauth --profile production system
```

The first command previews discovery; the second pins the confirmed identity and selects it if no default exists. A profile stores only the credential variable's **name** (override it with `--credential-env NAME`). Each remote command checks discovery against the pin before reading or sending the key. The Control origin must use HTTPS, except for HTTP on loopback. Run `profile list`, `inspect`, `check`, `use NAME`, or `remove NAME` to manage saved profiles. An intentional identity change requires `profile rebind NAME --endpoint ORIGIN --credential-env NEW_VARIABLE --yes`; omit `--yes` to compare the old and new identities first. Set `OWLAUTH_CONFIG_DIR` to override the configuration directory.

## Run commands

```sh
owlauth project list --belongs-to team-a --limit 25
owlauth project policy get "$PROJECT_ID"
owlauth application config get "$PROJECT_ID" "$APPLICATION_ID"
owlauth smtp deployment list
owlauth smtp project list "$PROJECT_ID"
owlauth webhook deliveries list "$PROJECT_ID" "$APPLICATION_ID" "$ENDPOINT_ID"
```

Use `owlauth --help` and `owlauth <command> --help` for the command tree and flags. Lists take `--cursor` (the previous response's `next_cursor`) and `--limit` (1–100). Repeat array flags such as `--allowed-origins` for multiple values; omitting them sends an empty array. Boolean flags that set state take `true` or `false`. Revision-fenced commands take `--expected-revision`; Project enable, disable, and delete also require `--yes`.

Mutations accept `--idempotency-key`. The server applies it only to eligible operations. Use a stable key when creating a server key, creating a webhook, rotating a webhook secret, or creating an identity mutation intent: values returned once cannot be recovered by replay, and a retry without the same key can create another resource or rotate another secret. Capture these successful responses directly into an approved secret-handling workflow.

Use `--client-secret-env NAME` or `--client-secret-stdin` for providers, and `--password-env NAME` or `--password-stdin` for SMTP. Pass the variable **name**, not its value. Stdin is read through EOF and removes one final LF or CRLF.

Successful commands emit one JSON value on stdout (`null` for no content); diagnostics and Control problems go to stderr. Webhook event commands show metadata without user projection payloads.

## Update

`owlauth update --dry-run` selects the latest stable CLI release without installing it. To pin a release, use `owlauth update --version X.Y.Z`. The bundled platform installer verifies the GitHub Release archive's SHA-256 checksum before replacing the executable.
