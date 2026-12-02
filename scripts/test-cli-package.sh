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

cargo package --locked --allow-dirty --package owlauth-types --package owlauth-cli
python3 scripts/check-crate-package.py \
  crates/owlauth-types/Cargo.toml crates/owlauth-cli/Cargo.toml

cargo build --locked --package owlauth-cli --bin owlauth
binary="${CARGO_TARGET_DIR:-target}/debug/owlauth"
if [[ -f "${binary}.exe" ]]; then binary="${binary}.exe"; fi
"$binary" --version
if [[ -n "${1:-}" ]]; then
  mkdir -p "$(dirname "$1")"
  cp "$binary" "$1"
fi
