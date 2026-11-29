#!/usr/bin/env bash
# A second, smaller overhead session: is the file-access policy the cost?
# none, tetragon (both policies) and tetragon-net (connect policy only),
# 2 rounds, order rotated. Written to results/overhead-extra/.
set -euo pipefail
cd "$(dirname "$0")/.."
export OUT_GROUP=overhead-extra
configs=(none tetragon-net tetragon)
for round in 1 2; do
  n=${#configs[@]}
  for i in $(seq 0 $((n - 1))); do
    cfg=${configs[$(( (i + round - 1) % n ))]}
    scripts/20-tool.sh install "$cfg"
    scripts/40-overhead.sh "$cfg" "$round"
  done
done
scripts/20-tool.sh uninstall
