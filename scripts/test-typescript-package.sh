#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

mkdir -p target
work="$(mktemp -d "$(pwd)/target/typescript-package.XXXXXX")"
trap 'rm -rf "$work"' EXIT
output="${1:-$work/dist}"
mkdir -p "$output" "$work/consumer"
output="$(cd "$output" && pwd)"
version="$(node -p "require('./sdks/typescript/package.json').version")"

pnpm --filter @owlauth/client build
(cd sdks/typescript && npm pack --pack-destination "$output")
archive="$output/owlauth-client-${version}.tgz"
tar -xOzf "$archive" package/LICENSE | cmp - LICENSE
npm install --offline --ignore-scripts --no-package-lock --no-audit --no-fund \
  --prefix "$work/consumer" "$archive"
(
  cd "$work/consumer"
  node --input-type=module - "$version" <<'JS'
import assert from 'node:assert/strict';
import { Client, VERSION } from '@owlauth/client';

assert.equal(typeof Client, 'function');
assert.equal(VERSION, process.argv[2]);
JS
)
