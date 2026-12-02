#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

cargo package --locked --allow-dirty --manifest-path sdks/rust/Cargo.toml
python3 scripts/check-crate-package.py sdks/rust/Cargo.toml
