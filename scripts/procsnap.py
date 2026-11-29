#!/usr/bin/env python3
"""Snapshot CPU time and memory of the security agents and the whole host.

  procsnap.py once            -> one JSON object on stdout
  procsnap.py loop OUT 1.0    -> one JSON line per interval until killed

Agent CPU is user+system time of the agent's own processes. eBPF programs
run in the context of the process that made the syscall, so their cost does
NOT show up here; it shows up in the workload's throughput and in host CPU.
POD_CGROUPS="web=/sys/fs/cgroup/...,bench=..." adds those pods' CPU time.
"""
import json
import os
import sys
import time

AGENTS = {"falco", "falcoctl", "tetragon", "hubble-export-s", "tetragon-operat"}
TICK = os.sysconf("SC_CLK_TCK")


def snap():
    procs = {}
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{pid}/stat") as f:
                raw = f.read()
            comm = raw[raw.index("(") + 1 : raw.rindex(")")]
            if comm not in AGENTS:
                continue
            fields = raw[raw.rindex(")") + 2 :].split()
            ticks = int(fields[11]) + int(fields[12])
            rss = 0
            with open(f"/proc/{pid}/status") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        rss = int(line.split()[1])
            p = procs.setdefault(comm, {"pids": 0, "cpu_s": 0.0, "rss_kb": 0})
            p["pids"] += 1
            p["cpu_s"] += ticks / TICK
            p["rss_kb"] += rss
        except (FileNotFoundError, ProcessLookupError, ValueError):
            continue
    with open("/proc/stat") as f:
        cpu = [int(x) for x in f.readline().split()[1:9]]
    with open("/proc/meminfo") as f:
        mem = {l.split(":")[0]: int(l.split()[1]) for l in f if l.split(":")[0] in ("MemTotal", "MemAvailable")}
    cgroups = {}
    for item in filter(None, os.environ.get("POD_CGROUPS", "").split(",")):
        name, path = item.split("=", 1)
        with open(os.path.join(path, "cpu.stat")) as f:
            usage = int(f.readline().split()[1])  # usage_usec
        cgroups[name] = {"cpu_s": usage / 1e6}
    return {"ts_ns": time.time_ns(), "procs": procs, "pod_cgroups": cgroups,
            "host_cpu_ticks": {"busy": sum(cpu) - cpu[3] - cpu[4], "total": sum(cpu)},
            "mem_kb": mem}


if __name__ == "__main__":
    if sys.argv[1] == "once":
        print(json.dumps(snap()))
    else:
        out = open(sys.argv[2], "a", buffering=1)
        while True:
            out.write(json.dumps(snap()) + "\n")
            time.sleep(float(sys.argv[3]))
