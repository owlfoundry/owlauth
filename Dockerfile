FROM rust:bookworm AS rust-builder

WORKDIR /workspace
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/owlauth-cli crates/owlauth-cli
COPY crates/owlauth-key-provider crates/owlauth-key-provider
COPY crates/owlauth-types crates/owlauth-types
COPY sdks/rust sdks/rust
COPY crates/owlauth-server/Cargo.toml crates/owlauth-server/build.rs crates/owlauth-server/README.md crates/owlauth-server/LICENSE crates/owlauth-server/
COPY crates/owlauth-server/migrations crates/owlauth-server/migrations
COPY crates/owlauth-server/src crates/owlauth-server/src
COPY crates/owlauth-server/web/dist crates/owlauth-server/web/dist
RUN cargo build --release --locked --package owlauth-server

FROM debian:bookworm-slim AS runtime

ARG OWLAUTH_VERSION=dev
ARG VCS_REF=unknown
ARG SOURCE_URL=https://github.com/owlfoundry/owlauth

LABEL org.opencontainers.image.title="OwlAuth" \
      org.opencontainers.image.description="Self-hostable Project Auth and identity infrastructure" \
      org.opencontainers.image.source="${SOURCE_URL}" \
      org.opencontainers.image.version="${OWLAUTH_VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.licenses="BSD-3-Clause"

RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates curl tini \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 owlauth \
    && useradd --uid 10001 --gid owlauth --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin owlauth

COPY --from=rust-builder --chown=owlauth:owlauth /workspace/target/release/owlauth-server /usr/local/bin/owlauth-server
COPY --chown=owlauth:owlauth LICENSE /usr/share/licenses/owlauth/LICENSE
COPY --chown=owlauth:owlauth crates/owlauth-server/third-party /usr/share/licenses/owlauth/third-party

USER owlauth
ENV OWLAUTH_MODE=auth \
    OWLAUTH_AUTH_LISTEN=0.0.0.0:8080
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD curl --fail --silent --show-error http://127.0.0.1:8080/health >/dev/null || exit 1
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/owlauth-server"]
