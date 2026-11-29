#!/usr/bin/env bash
# Install or remove one tool configuration.
#   20-tool.sh install   <none|falco|falco-all|falco-custom|tetragon-bare|tetragon|tetragon-net>
#   20-tool.sh uninstall
# tetragon-bare = chart defaults, no TracingPolicy (exec/exit events only).
# tetragon      = chart defaults + the two policies in k8s/tetragon/detect/.
# tetragon-net  = chart defaults + only the outbound-connect policy, to see
#                 what the file-access policy costs on its own.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/versions.env
FALCO_CHART=9.2.2
TETRAGON_CHART=${TETRAGON_VERSION#v}

uninstall() {
  kubectl delete tracingpolicies --all --ignore-not-found >/dev/null 2>&1 || true
  helm uninstall falco -n falco --wait >/dev/null 2>&1 || true
  helm uninstall tetragon -n kube-system --wait >/dev/null 2>&1 || true
  kubectl delete ns falco --ignore-not-found --wait >/dev/null
  # wait until no agent process is left on the host
  for _ in $(seq 1 60); do
    pgrep -x falco >/dev/null || pgrep -x tetragon >/dev/null || break
    sleep 2
  done
  rm -f /var/run/falco-out/events.json /var/log/tetragon/tetragon.log*
}

case "${1:-}" in
  uninstall) uninstall ;;
  install)
    cfg=${2:?config}
    uninstall
    case "$cfg" in
      none) ;;
      falco|falco-all|falco-custom)
        extra=()
        [ "$cfg" = falco-all ] && extra=(-f k8s/falco/values-all-rules.yaml)
        [ "$cfg" = falco-custom ] && extra=(-f k8s/falco/values-custom-rules.yaml)
        helm install falco falcosecurity/falco --version "$FALCO_CHART" -n falco --create-namespace \
          -f k8s/falco/values.yaml "${extra[@]}" --wait --timeout 5m >/dev/null
        kubectl -n falco rollout status ds/falco --timeout=300s
        # Falco is ready when it has loaded rules and opened the driver
        for _ in $(seq 1 60); do
          kubectl -n falco logs ds/falco -c falco 2>/dev/null | grep -q "Enabled event sources" && break
          sleep 2
        done
        kubectl -n falco logs ds/falco -c falco | grep -E "Falco version|Loading rules|Enabled event|driver|engine" | head -20
        ;;
      tetragon|tetragon-bare|tetragon-net)
        helm install tetragon cilium/tetragon --version "$TETRAGON_CHART" -n kube-system \
          -f k8s/tetragon/values.yaml --wait --timeout 5m >/dev/null
        kubectl -n kube-system rollout status ds/tetragon --timeout=300s
        if [ "$cfg" != tetragon-bare ]; then
          if [ "$cfg" = tetragon ]; then kubectl apply -f k8s/tetragon/detect/
          else kubectl apply -f k8s/tetragon/detect/outbound-connect.yaml; fi
          sleep 5
          kubectl exec -n kube-system ds/tetragon -c tetragon -- tetra tracingpolicy list
        fi
        ;;
      *) echo "unknown config $cfg" >&2; exit 2 ;;
    esac
    # settle: let startup bursts (rule loading, /proc scan) finish
    sleep 20
    ;;
  *) echo "usage: $0 install <config> | uninstall" >&2; exit 2 ;;
esac
