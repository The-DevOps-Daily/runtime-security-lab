#!/usr/bin/env bash
# Steady load with one tool installed. Records workload numbers and agent
# CPU/memory per phase.
#   40-overhead.sh <config> <round>
# Phases (nginx is capped at 1 CPU, the exec/dd pod at 1 CPU):
#   idle    60 s nothing, to see the agent's own baseline
#   fixed   fortio 2,000 req/s, 16 connections, 60 s: latency and host CPU
#   max     fortio unlimited, 32 connections, 30 s: throughput
#   exec    5,000 fork+exec of /bin/true in the bench pod
#   syscall dd 1-byte reads and writes, 2,000,000 each (every one passes
#           security_file_permission, the hook Tetragon's file policy uses)
set -euo pipefail
cd "$(dirname "$0")/.."
cfg=${1:?config}; round=${2:?round}
out=results/overhead/$cfg/r$round
rm -rf "$out"; mkdir -p "$out"
W=$(kubectl -n lab get pod web -o jsonpath='{.status.podIP}')
cg() { echo "/sys/fs/cgroup/kubepods.slice/kubepods-pod$(kubectl -n lab get pod "$1" -o jsonpath='{.metadata.uid}' | tr - _).slice"; }
export POD_CGROUPS="web=$(cg web),bench=$(cg bench)"

python3 scripts/procsnap.py loop "$out/samples.jsonl" 1 & spid=$!
trap 'kill $spid 2>/dev/null || true' EXIT

phase() { # name, then the command to time
  local name=$1; shift
  python3 scripts/procsnap.py once | jq -c --arg p "$name" --arg at start '. + {phase: $p, at: $at}' >> "$out/snaps.jsonl"
  "$@"
  python3 scripts/procsnap.py once | jq -c --arg p "$name" --arg at end '. + {phase: $p, at: $at}' >> "$out/snaps.jsonl"
}

# warm-up, not recorded
fortio load -quiet -qps 1000 -c 16 -t 10s "http://$W/" >/dev/null 2>&1

phase idle sleep 60
phase fixed fortio load -quiet -qps 2000 -c 16 -t 60s -json "$out/fixed.json" "http://$W/" 2>/dev/null
phase max fortio load -quiet -qps 0 -c 32 -t 30s -json "$out/max.json" "http://$W/" 2>/dev/null
# timed inside the pod with python, so kubectl exec setup is not counted
timed() { # json key, count, shell loop
  kubectl exec -n lab bench -- python3 -c '
import json, subprocess, sys, time
s = time.time_ns(); subprocess.run(["sh", "-c", sys.argv[3]], check=True); e = time.time_ns()
print(json.dumps({sys.argv[1]: int(sys.argv[2]), "ns": e - s}))' "$@"
}
phase exec timed execs 5000 'i=0; while [ $i -lt 5000 ]; do /bin/true; i=$((i+1)); done' > "$out/exec.json"
phase syscall timed rw_pairs 2000000 'dd if=/dev/zero of=/dev/null bs=1 count=2000000 2>/dev/null' > "$out/syscall.json"

# what the tool emitted during the round: counts only, the raw files are large
case "$cfg" in
  falco*)
    f=/var/run/falco-out/events.json
    jq -c 'select(.rule == "Falco internal: metrics snapshot") | .output_fields | with_entries(select(.key | test("^(scap\\.n_drops|scap\\.n_evts|falco\\.cpu_usage_perc|falco\\.memory_rss_mb|falco\\.num_evts|evt\\.time)$")))' "$f" > "$out/falco-metrics.jsonl"
    jq -c 'select(.source != "internal") | {rule, pod: (.output_fields["k8s.pod.name"] // "host")}' "$f" | sort | uniq -c > "$out/alert-counts.txt" ;;
  tetragon*)
    curl -s localhost:2112/metrics | grep -E "^tetragon_(events_exported|missed|bpf_missed|ringbuf|observer|notify|msg_op_total|policy)" > "$out/tetragon-metrics.txt" || true
    jq -c '{type: (keys - ["time","node_name","cluster_name","aggregation_info"])[0], pod: ((.process_exec // .process_exit // .process_kprobe).process.pod.name // "host")}' /var/log/tetragon/tetragon.log | sort | uniq -c > "$out/alert-counts.txt"
    wc -c < /var/log/tetragon/tetragon.log > "$out/export-bytes.txt" ;;
esac

jq -n --arg cfg "$cfg" --argjson round "$round" --arg date "$(date -u +%FT%TZ)" \
  --arg code "$(cat scripts/*.sh scripts/*.py k8s/*.yaml k8s/*/*.yaml k8s/tetragon/*/*.yaml victim/* | sha256sum | cut -c1-16)" \
  '{config: $cfg, round: $round, date: $date, code_sha: $code}' > "$out/meta.json"
echo "$cfg r$round: $(jq -c '{qps: .ActualQPS, p50: .DurationHistogram.Percentiles[0].Value, p99: .DurationHistogram.Percentiles[3].Value}' "$out/fixed.json") max=$(jq .ActualQPS "$out/max.json") exec=$(cat "$out/exec.json") dd=$(cat "$out/syscall.json")"
