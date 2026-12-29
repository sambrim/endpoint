#!/usr/bin/env python3
"""Collects the licence texts of all libraries that are built into the program.

Reads `cargo metadata` from standard input and writes to standard output.
"""

import json
import pathlib
import subprocess
import sys

NAMES = ("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "UNLICENSE")


def rust_licenses() -> list[pathlib.Path]:
    """The standard library's licence, from rustup or from Debian's packages."""
    command = ["rustc", "--print", "sysroot"]
    root = pathlib.Path(subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip())
    found = sorted(f for f in (root / "share/doc/rust").glob("*") if f.name.startswith(NAMES) and f.is_file())
    return found or sorted(pathlib.Path("/usr/share/doc").glob("libstd-rust-*-dev/copyright"))[-1:]


metadata = json.load(sys.stdin)
used = {node["id"] for node in metadata["resolve"]["nodes"]}
texts: dict[str, list[str]] = {}

for package in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
    if package["id"] not in used or package["source"] is None:
        continue
    title = f"{package['name']} {package['version']} ({package['license']})"
    folder = pathlib.Path(package["manifest_path"]).parent
    files = sorted(f for f in folder.iterdir() if f.name.upper().startswith(NAMES) and f.is_file())
    if not files:
        sys.exit(f"No licence text found for {title}")
    for file in files:
        text = file.read_text(encoding="utf-8", errors="replace").strip()
        texts.setdefault(text, []).append(title)

files = rust_licenses()
if not files:
    sys.exit("No licence text found for the Rust standard library")
for file in files:
    text = file.read_text(encoding="utf-8", errors="replace").strip()
    texts.setdefault(text, []).append("The Rust standard library (MIT OR Apache-2.0)")

print("Endpoint contains the libraries below, each under its own licence.")
for text, titles in texts.items():
    print("\n" + "=" * 78)
    print("\n".join(dict.fromkeys(titles)))
    print("-" * 78 + "\n" + text)
