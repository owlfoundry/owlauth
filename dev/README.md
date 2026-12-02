# Local development infrastructure

[`compose.yml`](compose.yml) runs PostgreSQL 17 on `127.0.0.1:5432` by default, with a named data volume and public development credentials.

From the repository root, on a fresh checkout:

```sh
make install
cp .env.example .env
make dev
```

`make dev-check` verifies `.env`, tools, Docker, and Compose without starting services. `make dev` clears inherited `OWLAUTH_*` settings, loads the root `.env`, starts PostgreSQL, and runs the Auth and Control backend in the foreground. Check `http://127.0.0.1:8080/ready` and `http://127.0.0.1:8081/ready`, or open `http://localhost:8081/console/` for the Control Console and `http://localhost:8080/auth/` for the Hosted Auth UI.

Run `make dev-up` or `make dev-down` to start or stop PostgreSQL independently. Use `make dev-status`, `make dev-logs`, or `make dev-postgres` to inspect it. `make dev-reset` deletes the PostgreSQL data volume and starts an empty service.

For Compose overrides, copy [`dev/.env.example`](.env.example) to `dev/.env`. If you change the port, database name, user, or password, update `OWLAUTH_DATABASE_URL` in the root `.env`. PostgreSQL does not reinitialize an existing volume when initialization credentials change. The local defaults must not be used outside a disposable environment.

Rust integration tests start separate Testcontainers PostgreSQL instances rather than using the Compose service. `make test-pg` requires Docker and fails on container startup errors.
