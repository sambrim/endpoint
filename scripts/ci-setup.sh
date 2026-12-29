#!/usr/bin/env bash
# Prepares GitHub's Ubuntu machines, which come with rustup, to build Endpoint.
set -euo pipefail
sudo apt-get update
sudo apt-get install --yes --no-install-recommends \
    build-essential ca-certificates dpkg-dev glib-networking libgtk-4-dev pkg-config python3
rustup toolchain install stable --profile minimal
rustup default stable
rustc --version
