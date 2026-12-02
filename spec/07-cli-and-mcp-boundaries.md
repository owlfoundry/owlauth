# 07. CLI and MCP boundaries

CLI and MCP expose the Control contract. Neither owns durable business state, makes direct PostgreSQL calls, or gains Runtime/Server API authority. The Control service makes all authorization and revision decisions.

## CLI discovery and output

1. Read `GET /.well-known/owlauth` with no operator secret. Validate the discovered Control descriptor and endpoint origin. Use HTTPS outside loopback.
2. Preview and pin the deployment before storing a profile. A profile stores identity information and the **name** of an environment variable, not its secret value.
3. Recheck discovery on each remote command before reading or sending the secret. Refuse drift until explicit rebind. Never infer a deployment's identity from an authenticated error.
4. Use reviewed DTOs and the mapped Control operation. Successful output is one JSON value on stdout, including `null` for a no-content response. Put diagnostics on stderr. Use cursor and revision flags when the operation supports them. Sensitive inputs use named environment variables or stdin.

Release tooling provides checksum-verified CLI installation and self-update. See the [CLI README](../crates/owlauth-cli/README.md) for profile, mutation, and update commands.

## Remote MCP

When enabled, Control advertises `mcp_url` in discovery, with the adapter mounted at `/mcp`. The `rmcp` adapter uses Streamable HTTP and the same bearer key as the Control router. Apply bearer admission to transport requests; check Host and supplied Origin against the configured Control URL. Bound request sizes, concurrency, results, and tool enumeration.

Tools derive from the reviewed Control operation inventory. Forward the same arguments, revision fences, idempotency rules, and service responses. A secret argument or one-time response is visible to the invoking client, including an agent. Do not mistake annotations for authorization or expose a new read/secret recovery operation through MCP. An integration plugin supplies workflow guidance only; it does not manage a local MCP process.

## Idempotency

Eligible mutations can carry an `Idempotency-Key`. Retain the Project/operation-scoped request fingerprint and a credential-free result for one day. Reject mismatched reuse. Return replay-safe metadata where applicable, never the first operation's one-time secret or hosted proof URL. Capture first responses in an approved workflow. Treat timeout after dispatch as uncertain until existing state has been inspected.
