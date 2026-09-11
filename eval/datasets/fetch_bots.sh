#!/usr/bin/env bash
# Fetch Splunk BOTS v1-v3 datasets. Large; downloads to eval/datasets/data/ (gitignored).
set -euo pipefail
DEST="$(dirname "$0")/data/bots"; mkdir -p "$DEST"
for v in botsv1 botsv2 botsv3; do
  # UNVERIFIED: some BOTS datasets are release tarballs, not clonable repos. Adjust per release.
  git clone --depth 1 "https://github.com/splunk/${v}.git" "$DEST/$v" || echo "manual download may be required for $v"
done
