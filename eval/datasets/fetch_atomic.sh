#!/usr/bin/env bash
set -euo pipefail
DEST="$(dirname "$0")/data"; mkdir -p "$DEST"
git clone --depth 1 https://github.com/redcanaryco/atomic-red-team.git "$DEST/atomic-red-team"
