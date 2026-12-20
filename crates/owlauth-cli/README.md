# OwlAuth v1 Control CLI

`owlauth` administers a self-hosted OwlAuth deployment through its Control HTTP API. Authenticate with the deployment's **Control operator API key**.

## Install

Use a `cli-v…` tag from the [OwlAuth releases](https://github.com/owlfoundry/owlauth/releases). The GitHub Release installers verify the binary archive against `SHA256SUMS` before installing it.

**macOS and Linux** (x86-64 and ARM64; Linux builds require glibc):

```sh
tag=cli-v0.4.0
curl -fsSLO "https://github.com/owlfoundry/owlauth/releases/download/$tag/install.sh"
OWLAUTH_VERSION="$tag" sh ./install.sh
```

The installer defaults to `$HOME/.local/bin`. Add it to your current shell's PATH if needed. Set `OWLAUTH_NO_MODIFY_PATH=1` to leave shell startup files unchanged.

**Windows** (x86-64, PowerShell):

```powershell
$tag = 'cli-v0.4.0'
Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/owlfoundry/owlauth/releases/download/$tag/install.ps1" -OutFile install.ps1
$env:OWLAUTH_VERSION = $tag
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

Add `$HOME\.local\bin` to PATH if the installer prompts you to do so. Both installers accept `OWLAUTH_INSTALL_DIR` to override the destination.

**Cargo** (build from crates.io on a supported Rust toolchain):

```sh
cargo install owlauth-cli --locked --version 0.4.0
```

Run `owlauth --version` to verify the install.

## Connect

```sh
owlauth profile add production --endpoint https://control.example.com
owlauth profile add production --endpoint https://control.example.com --yes
# Inject OWLAUTH_CONTROL_API_KEY from your secret manager before running remote commands.
owlauth --profile production system
owlauth --profile production maintenance drain --max-items 100
owlauth --profile production maintenance prune --batch-size 1000
```

`maintenance drain` processes due work on queues owned by the Control process and reports `next_due_at`. `--max-items` defaults to 100 per queue (1–1,000). `maintenance prune` deletes expired records; `--batch-size` defaults to 1,000 per retention class (1–10,000). Both print JSON reports.


The first command prints the discovery preview and exits with a nonzero status to request confirmation. The second pins the reviewed identity and selects it if no default exists. A profile stores only the credential variable's **name** (override it with `--credential-env NAME`). Each remote command checks discovery against the pin before reading or sending the key. The Control origin must use HTTPS, except for HTTP on loopback. Run `profile list`, `inspect`, `check`, `use NAME`, or `remove NAME` to manage saved profiles. An intentional identity change requires `profile rebind NAME --endpoint ORIGIN --credential-env NEW_VARIABLE --yes`; omit `--yes` to compare the old and new identities first. Set `OWLAUTH_CONFIG_DIR` to override the configuration directory.

## Run commands

```sh
owlauth project list --belongs-to team-a --limit 25
owlauth project policy get "$PROJECT_ID"
owlauth application config get "$PROJECT_ID" "$APPLICATION_ID"
owlauth smtp deployment list
owlauth smtp project list "$PROJECT_ID"
owlauth webhook deliveries list "$PROJECT_ID" "$APPLICATION_ID" "$ENDPOINT_ID"
```

Use Control resource UUIDs for Project, Application, and User IDs. `owlauth application providers PROJECT_UUID APPLICATION_UUID` returns the provider assignments in one response. `owlauth identity-mutation list PROJECT_UUID [--user-id USER_UUID]` lists identity mutation intents, optionally filtered by User.

Read the Application session policy and its revision before updating it:

```sh
owlauth application session-policy get PROJECT_UUID APPLICATION_UUID
owlauth application session-policy update PROJECT_UUID APPLICATION_UUID \
  --expected-revision 1 --idle-window-seconds 604800 --unbounded false --yes
```

This example uses a seven-day idle window and inherits the Project’s total lifetime. Use `--absolute-lifetime-seconds` to set a different cap or explicitly pass `--unbounded true` to omit the cap. To restore fixed expiry for new sign-ins, omit both durations and pass `--unbounded false`. A changed policy invalidates prior renewable grants for that Application. On a revision conflict, read the current policy before saving again.

Paginated commands take `--cursor` (the previous response's `next_cursor`) and `--limit` (1–100). Use `owlauth <command> --help` to check which flags a command supports. Repeat array flags such as `--allowed-origins` for multiple values; omitting them sends an empty array. Boolean flags that set state take `true` or `false`. Revision-fenced commands take `--expected-revision`; Project enable, disable, and delete also require `--yes`.

Mutations accept `--idempotency-key`. The server applies it only to eligible operations. Use a stable key when creating a server key, creating a webhook, rotating a webhook secret, or creating an identity mutation intent: values returned once cannot be recovered by replay, and a retry without the same key can create another resource or rotate another secret. Capture these successful responses directly into an approved secret-handling workflow.

Use `--client-secret-env NAME` or `--client-secret-stdin` for providers, and `--password-env NAME` or `--password-stdin` for SMTP. For environment-based input, pass the variable **name**. Stdin is read through EOF and removes one final LF or CRLF.

Successful commands emit one JSON value on stdout (`null` for no content); diagnostics and Control problems go to stderr. Webhook event commands show metadata without user projection payloads.

## Update

`owlauth update --dry-run` reports the selected stable release without installing it. Pin a release with `--version X.Y.Z`, use `--force` to reinstall or downgrade, or choose a destination with `--install-dir DIRECTORY`. The bundled installer verifies the archive's SHA-256 checksum before replacement and leaves shell startup files unchanged.

On Windows, a successful update reports `staged`: the installer waits for the running CLI to exit, then replaces the executable. Run `owlauth --version` to confirm the new version.
