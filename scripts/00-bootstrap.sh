#!/usr/bin/env bash
# Run as root on a throwaway Ubuntu 24.04 amd64 host. Installs k3s, helm,
# fortio and docker (only to build the victim image), then imports the image
# into k3s and stops docker so it does not add noise to the measurements.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/versions.env

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q docker.io jq python3 curl ca-certificates

if ! command -v k3s >/dev/null; then
  curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION="$K3S_VERSION" \
    INSTALL_K3S_EXEC="--disable traefik --write-kubeconfig-mode 644" sh -
fi
mkdir -p ~/.kube && cp /etc/rancher/k3s/k3s.yaml ~/.kube/config

if ! command -v helm >/dev/null; then
  curl -sfL "https://get.helm.sh/helm-${HELM_VERSION}-linux-amd64.tar.gz" | tar -xz -C /tmp
  install /tmp/linux-amd64/helm /usr/local/bin/helm
fi

if ! command -v fortio >/dev/null; then
  curl -sfL -o /tmp/fortio.deb \
    "https://github.com/fortio/fortio/releases/download/v${FORTIO_VERSION}/fortio_${FORTIO_VERSION}_amd64.deb"
  dpkg -i /tmp/fortio.deb
fi

helm repo add falcosecurity https://falcosecurity.github.io/charts >/dev/null
helm repo add cilium https://helm.cilium.io >/dev/null
helm repo update >/dev/null

systemctl start docker.socket docker.service
docker build -q -t rtsec-victim:v1 victim/
docker save rtsec-victim:v1 | k3s ctr images import -
for img in nginx:1.29-alpine alpine:3.22; do
  docker pull -q "$img" && docker save "$img" | k3s ctr images import -
done
systemctl stop docker.socket docker.service
systemctl disable docker.socket docker.service

kubectl wait --for=condition=Ready node --all --timeout=120s
k3s --version | head -1
helm version --short
fortio version
