#!/usr/bin/env bash
# (Re)create the lab namespace: victim app, nginx and an exec-bench pod.
set -euo pipefail
cd "$(dirname "$0")/.."
NODE_IP=$(curl -s -4 http://169.254.169.254/metadata/v1/interfaces/public/0/ipv4/address)
kubectl delete ns lab --ignore-not-found --wait
sed "s/__NODE_IP__/$NODE_IP/" k8s/workloads.yaml | kubectl apply -f -
kubectl -n lab wait --for=condition=Ready pod --all --timeout=120s
kubectl -n lab get pod -o wide
