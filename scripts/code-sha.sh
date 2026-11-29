#!/usr/bin/env bash
# Short hash of everything that shapes a run, stamped into each meta.json.
# LC_ALL=C fixes the glob order, so the hash is the same on any machine.
export LC_ALL=C
cd "$(dirname "$0")/.."
cat scripts/*.sh scripts/*.py k8s/*.yaml k8s/*/*.yaml k8s/tetragon/*/*.yaml victim/* | sha256sum | cut -c1-16
