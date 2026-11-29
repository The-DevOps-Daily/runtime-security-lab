#!/usr/bin/env bash
# Run the attack cases REPS times against the victim pod with one tool
# installed, and record: what the app saw (cases.jsonl), what the attacker's
# listener received (listener.jsonl) and every alert/event with the time it
# reached the node's disk (alerts.jsonl).
#   30-detect.sh <config> [REPS]
set -euo pipefail
cd "$(dirname "$0")/.."
cfg=${1:?config}; reps=${2:-10}
out=results/detect/$cfg
rm -rf "$out"; mkdir -p "$out"

case "$cfg" in
  falco*) src=/var/run/falco-out/events.json ;;
  tetragon*) src=/var/log/tetragon/tetragon.log ;;
  *) src="" ;;
esac

python3 scripts/listener.py "$out/listener.jsonl" & lpid=$!
tpid=""
if [ -n "$src" ]; then python3 scripts/stamp-tail.py "$src" "$out/alerts.jsonl" & tpid=$!; fi
trap 'kill $lpid $tpid 2>/dev/null || true' EXIT
sleep 2

V=$(kubectl -n lab get pod victim -o jsonpath='{.status.podIP}')
curl -sf "http://$V:8080/cleanup" >/dev/null

for r in $(seq 1 "$reps"); do
  for c in shell shadow binwrite outbound revshell miner; do
    curl -s "http://$V:8080/run?case=$c" | jq -c --argjson rep "$r" '. + {rep: $rep}' >> "$out/cases.jsonl"
    # cleanup runs outside the case window (t1 + 1.5 s), see analysis/summarize.py
    sleep 2; curl -sf "http://$V:8080/cleanup" >/dev/null; sleep 1
  done
  # an interactive shell through kubectl exec, with a real TTY
  t0=$(date +%s%N)
  txt=$(printf 'id\nexit\n' | script -qec "kubectl exec -it -n lab victim -- sh" /dev/null 2>&1 | tr -d '\r' | head -c 300 || true)
  t1=$(date +%s%N)
  jq -nc --arg c kexec --argjson t0 "$t0" --argjson t1 "$t1" --argjson rep "$r" --arg out "$txt" \
    '{case: $c, t0_ns: $t0, t1_ns: $t1, rep: $rep, stdout: $out}' >> "$out/cases.jsonl"
  sleep 3
done
sleep 5

jq -n --arg cfg "$cfg" --arg date "$(date -u +%FT%TZ)" --arg kernel "$(uname -r)" \
  --arg code "$(cat scripts/*.sh scripts/*.py k8s/*.yaml k8s/*/*.yaml k8s/tetragon/*/*.yaml victim/* | sha256sum | cut -c1-16)" \
  --arg tool "$(helm list -A -o json | jq -c '[.[] | {name, chart, app_version}]')" \
  '{config: $cfg, date: $date, kernel: $kernel, code_sha: $code, helm: ($tool | fromjson)}' > "$out/meta.json"
wc -l "$out"/*.jsonl
