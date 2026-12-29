#!/usr/bin/env bash
# Prints the changelog entry for a tag such as v0.1.0. Fails if the tag does
# not match the version in Cargo.toml, or if there is no entry.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
if [[ ${1:-} != "v$version" ]]; then
    echo "Tag '${1:-}' does not match version $version in Cargo.toml" >&2
    exit 1
fi
notes=$(awk -v title="## $version " '
    index($0, "## ") == 1 { inside = index($0, title) == 1; next }
    inside' CHANGELOG.md)
[[ -n ${notes//[[:space:]]/} ]] || { echo "No changelog entry for $version" >&2; exit 1; }
printf '%s\n' "$notes" | sed '/./,$!d'
