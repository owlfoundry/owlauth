# OwlAuth hosted web

This private workspace package owns the two browser surfaces embedded by `owlauth-server`:

- the Runtime Hosted Authentication UI (`/auth/`);
- the Control Management Console (`/console/`).

The accepted stack and validation boundary are defined by
[`TS-002`](../../../spec/technology/ts-002-hosted-web-and-asset-pipeline.md). Browser authority,
route separation, credential handling, and external URL behavior remain owned by
[`spec/09`](../../../spec/09-hosted-web-surfaces-and-control-auth.md).

## Plane boundaries

Each application has an independent entry graph, TypeScript project, Vite configuration, output
root, manifest, generated client, and Rust embed root. Shared code is authority-free and cannot
import either plane.

| Path                               | Ownership                                                           |
| ---------------------------------- | ------------------------------------------------------------------- |
| `src/runtime/`                     | Runtime Hosted Authentication UI only                               |
| `src/control/`                     | Control Management Console only                                     |
| `src/shared/`                      | Authority-free components, tokens, and safe helpers                 |
| `src/generated/runtime-openapi.ts` | Committed type-only Runtime contract                                |
| `src/generated/control-openapi.ts` | Committed type-only Control contract                                |
| `scripts/`                         | Contract drift, source boundary, and deterministic asset validation |
| `dist/runtime/`                    | Tracked prepared Runtime assets and normalized server manifest      |
| `dist/control/`                    | Tracked prepared Control assets and normalized server manifest      |

Vite is configured to emit no shared cross-plane chunks. The source scanner rejects plane-crossing
imports, inline style mutations, unreviewed remote URLs, and `@owlauth/client` imports. The only
allowed browser storage access is in `control/i18n/storage.ts`, which reads and writes the
non-secret `owlauth.console.locale` preference. All other `localStorage` access and any use of
`sessionStorage`, `indexedDB`, `caches`, or `document.cookie` are forbidden. Runtime has no browser
storage access. Each Tailwind entry scans only its own plane and `src/shared/`. Prepared manifests
separate eager scripts and stylesheets from the full asset allowlist, which includes the bundled
Latin variable fonts (`Inter Variable` and `JetBrains Mono Variable`). Runtime also bundles the
[Noto Sans Arabic variable font](OFL-Noto-Sans-Arabic.txt) and requests it only when the Hosted
document uses Arabic.

## Commands

From the repository root:

```bash
make web-contracts
make web-check
make web-build
```

`web-contracts` exports Runtime and Control OpenAPI documents from `owlauth-types` and updates only
the two committed generated type files. `web-check` runs boundary validation, ESLint, Prettier,
TypeScript project references, Vitest, and build-script tests. `web-build` rejects contract drift,
rebuilds both planes independently, then normalizes and verifies the server asset manifests.

Prepared `dist/` trees are tracked so an ordinary Cargo source build and a crates.io package build
remain deterministic and offline. `owlauth-server/build.rs` rejects missing, stale, extra,
symlinked, or digest-mismatched files before Rust compilation. The production binary embeds the two
roots separately and never serves this directory from the filesystem.

## Browser authority

Runtime serves login, email verification (OTP and explicit magic-link confirmation), browser logout,
and identity-mutation proof flows under Auth origin using transaction-scoped cookies and CSRF
tokens. Control serves deployment and Project administration under Control origin using a
server-issued `HttpOnly; SameSite=Strict` browser session. The Console sends the operator key only
to establish that session and never retains it. Explicit lock clears the cookie and the local query
cache.
