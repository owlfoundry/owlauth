# Getting started

Start OwlAuth with PostgreSQL 17, create a Project and Application in the Control Console, and complete a full sign-in round trip.

## 1. Start OwlAuth and PostgreSQL

Run the commands below from a repository checkout. The repository's [`compose.yml`](https://github.com/owlfoundry/owlauth/blob/main/compose.yml) starts PostgreSQL 17 and `owlauth-server` in `all` mode (Auth on `:8080`, Control on `:8081`). Generate a database password and four independent 32-byte random keys in `.env.quickstart` on first setup:

```sh
key() { openssl rand 32 | openssl base64 -A | tr '+/' '-_' | tr -d '='; }
cat > .env.quickstart <<EOF
POSTGRES_PASSWORD=$(key)
OWLAUTH_DEPLOYMENT_ID=local-quickstart
OWLAUTH_RUNTIME_ROOT_KEYS=1:$(key)
OWLAUTH_CUSTODY_ROOT_KEYS=1:$(key)
OWLAUTH_SERVER_KEY_DIGEST_KEYS=1:$(key)
OWLAUTH_CONTROL_API_KEY=owl_ctrl_v1_$(key)
EOF

docker compose --env-file .env.quickstart up -d
```

Verify both listeners report ready:

```sh
curl -fsS http://127.0.0.1:8080/ready
curl -fsS http://127.0.0.1:8081/ready
```

To build and run the server from source, use `make install`, `cp .env.example .env`, and `make dev` (see [CONTRIBUTING.md](https://github.com/owlfoundry/owlauth/blob/main/CONTRIBUTING.md)).

## 2. Create a Project and Application in Control Console

1. Open **`http://localhost:8081/console/`** and paste `OWLAUTH_CONTROL_API_KEY` from `.env.quickstart` to unlock.
2. Click **Create Project**, give it a name (for example `Acme`), and open it.
3. Open **Applications → Create Application** with:
   - **Allowed origins:** `http://localhost:3000`
   - **Redirect URIs:** `http://localhost:3000/auth/callback`
   - **Projection fields:** `display_name`, `verified_email`
4. Copy the Project **Public ID** (`owl_prj_...`), Application **Public ID** (`owl_app_...`), and **Publishable Key** (`owl_pk_...`).
5. Enable a sign-in method for the Application:
   - **Upstream provider (GitHub or OIDC):** Go to **Authentication → Providers**, add a provider, register the displayed callback URI (`http://localhost:8080/projects/<project_public_id>/auth/callback/<provider_key>`) with your IdP, then assign it under **Applications → Your App → Authentication**.
   - **Passwordless email:** Go to **Authentication → Passwordless Email**, configure and test an active SMTP server, enable the Project email policy (OTP and/or magic link), and enable email under **Applications → Your App → Authentication**.

### Create resources from the CLI

Install `owlauth` (see [CLI & agent integrations](agent-integrations.md)), pin the local Control endpoint, and create the same resources from the terminal:

```sh
set -a && . ./.env.quickstart && set +a
owlauth profile add local --endpoint http://localhost:8081
owlauth profile add local --endpoint http://localhost:8081 --yes
owlauth --profile local project create --name Acme
owlauth --profile local application create "$PROJECT_ID" \
  --name Web \
  --allowed-origins http://localhost:3000 \
  --redirect-uris http://localhost:3000/auth/callback
```

Use internal UUIDs (`id`) for Control commands and public IDs (`owl_prj_...`, `owl_app_...`) for Runtime SDKs.

## 3. Run your first sign-in flow

Verify Auth serves the public Application configuration:

```sh
curl -fsS --get --data-urlencode "application_id=$APPLICATION_PUBLIC_ID" \
  "http://localhost:8080/v1/projects/$PROJECT_PUBLIC_ID/auth/config"
```

1. Start a login with a [Runtime SDK](sdks.md). Enable `allowInsecureHttp` for local loopback HTTP in TypeScript; the SDK guide shows the Python and Rust equivalents.
2. Redirect the user's browser to the `hosted_url` from `startLogin` (`http://localhost:8080/auth/interactions/...`), where the [Hosted Auth UI](web-surfaces.md) handles sign-in.
3. OwlAuth redirects back to `http://localhost:3000/auth/callback` with `handoff_code` and `state`. In your callback handler, pass the full URL and the pending login to `completeLogin` for access and refresh tokens, then call `currentUser` to read the signed-in user.

Stop the quickstart stack with `docker compose --env-file .env.quickstart down` (add `-v` to wipe the local PostgreSQL volume).
