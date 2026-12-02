#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Assemble the three crates together so Cargo can verify against the packaged
# development dependencies without fetching unpublished versions from crates.io.
cargo package --locked --allow-dirty \
  --package owlauth-key-provider --package owlauth-types --package owlauth-server
python3 scripts/check-crate-package.py \
  crates/owlauth-key-provider/Cargo.toml crates/owlauth-types/Cargo.toml crates/owlauth-server/Cargo.toml
