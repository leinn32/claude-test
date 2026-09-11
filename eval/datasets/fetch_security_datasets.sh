#!/usr/bin/env bash
set -euo pipefail
DEST="$(dirname "$0")/data"; mkdir -p "$DEST"
git clone --depth 1 https://github.com/OTRF/Security-Datasets.git "$DEST/Security-Datasets"
