#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

mkdir -p target
work="$(mktemp -d "$(pwd)/target/python-package.XXXXXX")"
trap 'rm -rf "$work"' EXIT
output="${1:-$work/dist}"
version="$(python3 -c 'import tomllib; print(tomllib.load(open("sdks/python/pyproject.toml", "rb"))["project"]["version"])')"

uv build --no-sources --no-create-gitignore --package owlauth-client --out-dir "$output"
wheel="$output/owlauth_client-${version}-py3-none-any.whl"
sdist="$output/owlauth_client-${version}.tar.gz"
uv run --locked twine check "$wheel" "$sdist"

for archive in "$wheel" "$sdist"; do
  uv venv --clear "$work/venv"
  python_bin="$work/venv/bin/python"
  uv pip install --no-deps --link-mode copy --python "$python_bin" "$archive"
  "$python_bin" -I - "$version" "$PWD/LICENSE" <<'PYTHON'
import importlib.metadata
import sys
from pathlib import Path

import owlauth

assert owlauth.__version__ == sys.argv[1]
distribution = importlib.metadata.distribution("owlauth-client")
assert distribution.version == sys.argv[1]
license_file = next(path for path in distribution.files if path.parts[-2:] == ("licenses", "LICENSE"))
assert license_file.read_binary() == Path(sys.argv[2]).read_bytes()
PYTHON
done
