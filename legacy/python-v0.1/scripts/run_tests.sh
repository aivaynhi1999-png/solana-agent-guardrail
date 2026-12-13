#!/usr/bin/env bash
# Runs the full offline test suite (no network, stdlib only).
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m unittest discover -s tests -t . -v
