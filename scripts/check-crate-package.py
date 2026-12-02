#!/usr/bin/env python3
"""Check required files in locally built crates."""

import argparse
import os
import tarfile
import tomllib
from pathlib import Path


def check_package(manifest: Path, target: Path) -> None:
    package = tomllib.loads(manifest.read_text(encoding="utf-8"))["package"]
    name = package["name"]
    root = f"{name}-{package['version']}"
    archive = target / "package" / f"{root}.crate"
    required = ["README.md"]
    if name == "owlauth-server":
        required += ["build.rs", "third-party/README.md", "third-party/rmcp/LICENSE"]
        migrations = (manifest.parent / "migrations").glob("*.sql")
        required += [f"migrations/{path.name}" for path in migrations]

    with tarfile.open(archive) as crate:
        license_file = crate.extractfile(f"{root}/LICENSE")
        if license_file is None or license_file.read() != Path("LICENSE").read_bytes():
            raise SystemExit(f"{archive}: LICENSE differs from the repository's BSD license")
        for relative in required:
            if not crate.getmember(f"{root}/{relative}").isfile():
                raise SystemExit(f"{archive}: expected regular file {relative}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", nargs="+", type=Path)
    args = parser.parse_args()
    target = Path(os.environ.get("CARGO_TARGET_DIR", "target"))
    for manifest in args.manifest:
        try:
            check_package(manifest, target)
        except (KeyError, OSError, tarfile.TarError) as error:
            raise SystemExit(f"{manifest}: could not verify crate contents: {error}") from error


if __name__ == "__main__":
    main()
