#!/usr/bin/env bash
# Everything, in order. About 2.5 hours on a 4 vCPU droplet.
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/10-workloads.sh

for cfg in none falco falco-all tetragon; do
  scripts/20-tool.sh install "$cfg"
  scripts/30-detect.sh "$cfg" 10
done
# tetragon is still installed with its detection policies
scripts/50-enforce.sh 5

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
scripts/20-tool.sh uninstall
