#!/usr/bin/env bash
# Everything, in order. About 2 hours on a 4 vCPU droplet.
#   SKIP_OVERHEAD=1 60-run-all.sh   detection and enforcement only (~40 min)
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/10-workloads.sh

for cfg in none falco falco-all falco-custom tetragon-bare tetragon; do
  scripts/20-tool.sh install "$cfg"
  scripts/30-detect.sh "$cfg" 10
done
# tetragon is still installed with its detection policies
scripts/50-enforce.sh 5

if [ -z "${SKIP_OVERHEAD:-}" ]; then
  configs=(none falco falco-all tetragon-bare tetragon)
  for round in 1 2 3; do
    # rotate the order each round so no config always runs first or last
    n=${#configs[@]}
    for i in $(seq 0 $((n - 1))); do
      cfg=${configs[$(( (i + round - 1) % n ))]}
      scripts/20-tool.sh install "$cfg"
      scripts/40-overhead.sh "$cfg" "$round"
    done
  done
fi
scripts/20-tool.sh uninstall
