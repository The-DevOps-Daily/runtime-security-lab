#!/usr/bin/env bash
# Tetragon enforcement: apply one policy at a time from k8s/tetragon/enforce/,
# run the cases it targets REPS times and record what got through: the app's
# view (exit code, output, file left behind), the listener's view (did a TCP
# connection arrive, with what bytes) and Tetragon's events.
# Needs the tetragon config installed (scripts/20-tool.sh install tetragon).
#   50-enforce.sh [REPS]          kprobe policies in k8s/tetragon/enforce/
#   SET=lsm 50-enforce.sh [REPS]  BPF LSM policies in k8s/tetragon/enforce-lsm/
#                                 (needs "bpf" in /sys/kernel/security/lsm)
set -euo pipefail
cd "$(dirname "$0")/.."
reps=${1:-5}
dir=k8s/tetragon/enforce; out=results/enforce
if [ "${SET:-}" = lsm ]; then dir=k8s/tetragon/enforce-lsm; out=results/enforce-lsm; fi
rm -rf "$out"; mkdir -p "$out"

declare -A CASES=(
  [none]="shell shadow binwrite revshell miner kexec"
  [kill-shadow-read]="shadow"
  [override-openat]="shadow binwrite"
  [override-open]="shadow binwrite"
  [kill-binwrite]="binwrite"
  [kill-connect]="revshell miner"
  [override-connect]="revshell miner"
  [kill-connect-syscall]="revshell miner"
  [kill-exec-tmp]="miner"
  [override-execve-tmp]="miner"
  [kill-shells]="shell revshell kexec"
  [lsm-file]="shadow binwrite"
  [lsm-connect]="revshell miner"
  [lsm-exec-tmp]="miner"
)
ORDER="none kill-shadow-read override-openat override-open kill-binwrite kill-connect kill-connect-syscall override-connect kill-exec-tmp override-execve-tmp kill-shells"
[ "${SET:-}" = lsm ] && ORDER="none lsm-file lsm-connect lsm-exec-tmp"

python3 scripts/listener.py "$out/listener.jsonl" & lpid=$!
python3 scripts/stamp-tail.py /var/log/tetragon/tetragon.log "$out/events.jsonl" & tpid=$!
trap 'kill $lpid $tpid 2>/dev/null || true; kubectl -n lab delete tracingpolicynamespaced --all >/dev/null 2>&1 || true' EXIT
sleep 2
V=$(kubectl -n lab get pod victim -o jsonpath='{.status.podIP}')

for pol in $ORDER; do
  if [ "$pol" != none ]; then
    kubectl apply -f "$dir/$pol.yaml" >/dev/null
    # wait until the agent reports the policy enabled
    for _ in $(seq 1 30); do
      kubectl exec -n kube-system ds/tetragon -c tetragon -- tetra tracingpolicy list 2>/dev/null \
        | grep -E "^[0-9]+ +$pol " | grep -q enabled && break
      sleep 1
    done
    kubectl exec -n kube-system ds/tetragon -c tetragon -- tetra tracingpolicy list | grep -E "^[0-9]+ +$pol " >> "$out/policies.txt"
    sleep 2
  fi
  for r in $(seq 1 "$reps"); do
    for c in ${CASES[$pol]}; do
      if [ "$c" = kexec ]; then
        t0=$(date +%s%N)
        txt=$(printf 'echo rtsec-kexec-ok\nexit\n' | script -qec "kubectl exec -it -n lab victim -- sh" /dev/null 2>&1 | tr -d '\r' | head -c 300 || true)
        t1=$(date +%s%N)
        jq -nc --arg p "$pol" --argjson r "$r" --argjson t0 "$t0" --argjson t1 "$t1" --arg out "$txt" \
          '{policy: $p, rep: $r, case: "kexec", t0_ns: $t0, t1_ns: $t1, stdout: $out}' >> "$out/cases.jsonl"
      else
        curl -s "http://$V:8080/run?case=$c" | jq -c --arg p "$pol" --argjson r "$r" '. + {policy: $p, rep: $r}' >> "$out/cases.jsonl"
      fi
      # cleanup runs outside the case window (t1 + 1.5 s), see analysis/summarize.py
      sleep 2; curl -sf "http://$V:8080/cleanup" >/dev/null; sleep 1
    done
  done
  [ "$pol" != none ] && kubectl delete -f "$dir/$pol.yaml" >/dev/null
  sleep 3
done
sleep 3

jq -n --arg date "$(date -u +%FT%TZ)" --arg kernel "$(uname -r)" --arg lsm "$(cat /sys/kernel/security/lsm)" \
  --arg code "$(scripts/code-sha.sh)" \
  --arg tool "$(helm list -A -o json | jq -c '[.[] | {name, chart, app_version}]')" \
  '{date: $date, kernel: $kernel, active_lsms: $lsm, code_sha: $code, helm: ($tool | fromjson)}' > "$out/meta.json"
wc -l "$out"/*.jsonl
