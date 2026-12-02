#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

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
