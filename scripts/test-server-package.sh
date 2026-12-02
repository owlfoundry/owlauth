#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Cargo treats local tmp-registry crates as immutable by version (0.0.0-dev),
# reusing both unpacked sources and compiled registry artifacts across runs.
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
target_dir="${CARGO_TARGET_DIR:-target}"
rm -rf "${cargo_home}"/registry/src/-*/owlauth-*-0.0.0-dev \
  "${target_dir}"/debug/.fingerprint/owlauth-{key-provider,types}-* \
  "${target_dir}"/debug/deps/{lib,}owlauth_{key_provider,types}-*

# Assemble the three crates together so Cargo can verify against the packaged
# development dependencies without fetching unpublished versions from crates.io.
cargo package --locked --allow-dirty \
  --package owlauth-key-provider --package owlauth-types --package owlauth-server
python3 scripts/check-crate-package.py \
  crates/owlauth-key-provider/Cargo.toml crates/owlauth-types/Cargo.toml crates/owlauth-server/Cargo.toml
