#!/usr/bin/env python3
"""Check that local .env includes every non-empty setting defined in .env.example."""

from __future__ import annotations

import re
import shlex
import sys
from pathlib import Path

ASSIGNMENT = re.compile(r"^([A-Z][A-Z0-9_]*)=(.*)$")


def assignments(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line_number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            words = shlex.split(line, comments=True, posix=True)
        except ValueError as error:
            raise ValueError(f"{path}:{line_number}: invalid shell assignment") from error
        if len(words) != 1:
            raise ValueError(f"{path}:{line_number}: expected one KEY=value assignment")
        match = ASSIGNMENT.fullmatch(words[0])
        if match is None:
            raise ValueError(f"{path}:{line_number}: expected KEY=value")
        values[match.group(1)] = match.group(2)
    return values


def main() -> int:
    template_path = Path(".env.example")
    local_path = Path(".env")
    if not local_path.is_file():
        print("Missing .env; run: cp .env.example .env", file=sys.stderr)
        return 1

    try:
        template = assignments(template_path)
        local = assignments(local_path)
    except (OSError, UnicodeError, ValueError) as error:
        print(f"Cannot validate local .env: {error}", file=sys.stderr)
        return 1

    missing = sorted(template.keys() - local.keys())
    empty = sorted(key for key in template.keys() & local.keys() if local[key] == "")
    if not missing and not empty:
        return 0

    print("Local .env is out of date with .env.example.", file=sys.stderr)
    if missing:
        print("Missing settings:", file=sys.stderr)
        for key in missing:
            print(f"  {key}", file=sys.stderr)
    if empty:
        print("Empty settings:", file=sys.stderr)
        for key in empty:
            print(f"  {key}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
