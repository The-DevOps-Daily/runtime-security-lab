#!/usr/bin/env bash
# Add "bpf" to the kernel's active LSM list and reboot. Ubuntu 24.04 builds
# the kernel with CONFIG_BPF_LSM=y but does not enable it at boot, so
# Tetragon's lsmhooks policies cannot load until you do this.
set -euo pipefail
current=$(cat /sys/kernel/security/lsm)
case ",$current," in *,bpf,*) echo "bpf LSM already active: $current"; exit 0 ;; esac
echo "GRUB_CMDLINE_LINUX=\"\$GRUB_CMDLINE_LINUX lsm=$current,bpf\"" > /etc/default/grub.d/99-bpf-lsm.cfg
update-grub
echo "rebooting; after boot /sys/kernel/security/lsm should end in ,bpf"
reboot
