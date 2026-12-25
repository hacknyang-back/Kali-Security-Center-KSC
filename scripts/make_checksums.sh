#!/usr/bin/env bash
# Generate SHA256SUMS for tracked files (release preparation; signing is a separate HackNyang policy).
set -euo pipefail
cd "$(dirname "$0")/.."
# memory/ is left out: the release gate writes the test and review lines into memory/LOG.md after this list is made.
git ls-files -z ':!SHA256SUMS' ':!memory' | xargs -0 sha256sum > SHA256SUMS
echo "SHA256SUMS written ($(wc -l < SHA256SUMS) files)"
