#!/usr/bin/env python3
"""Turn results/ into results/summary/{summary.json,summary.md}.

Detection rules, stated once so both tools are judged the same way:
  Falco:    any Falco alert (not the internal metrics rule) from pod `victim`
            whose event time falls inside the case window.
  Tetragon: Tetragon has no ruleset; it emits events. A case counts as
            detected when an event in the window matches the predicate in
            TETRAGON_PREDICATES below: a hit on one of our two detection
            policies, or a process_exec that a one-line filter would flag.
Case window: from the moment the app starts the command (t0) to 1.5 s after
it returns (t1). The harness cleans up (removes dropped files) 2 s after t1,
outside every window, and alerts outside all windows are counted separately.
Usage: summarize.py [results_dir]
"""
import json
import statistics as st
import sys
from datetime import datetime, timezone
from pathlib import Path

R = Path(sys.argv[1] if len(sys.argv) > 1 else "results")
CASES = ["shell", "shadow", "binwrite", "outbound", "revshell", "miner", "kexec"]
SHELLS = {"/bin/sh", "/bin/ash", "/bin/bash", "/bin/dash", "/usr/bin/bash", "/bin/busybox"}
BIN_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/")
WINDOW_AFTER_NS = 1_500_000_000
# Every HTTP-triggered case starts with python -> sh (that is how the
# injection works), so our custom "shell spawned by an application" rule
# fires in all six of those windows.
# It only counts as a detection for the shell case itself.
FALCO_SHELL_RULE = "Shell spawned by an application in a container"


def jl(path, optional=False):
    p = Path(path)
    if not p.exists():
        if optional:
            return []
        sys.exit(f"missing input: {p}")
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def ts_ns(s):
    """RFC3339 with up to 9 fractional digits -> ns since epoch."""
    base, frac = s.rstrip("Z").split(".") if "." in s else (s.rstrip("Z"), "0")
    sec = datetime.fromisoformat(base).replace(tzinfo=timezone.utc).timestamp()
    return int(sec) * 1_000_000_000 + int(frac.ljust(9, "0")[:9])


def med(xs):
    return round(st.median(xs), 2) if xs else None


# ---------- event normalisation ----------
def norm_falco(rec):
    ev = rec["ev"]
    if ev.get("source") == "internal" or "rule" not in ev:
        return None
    of = ev.get("output_fields", {})
    return {"rx": rec["rx_ns"], "t": ts_ns(ev["time"]), "pod": of.get("k8s.pod.name"),
            "label": ev["rule"], "prio": ev.get("priority")}


def tetra_body(ev):
    for k in ("process_exec", "process_kprobe", "process_exit", "process_lsm"):
        if k in ev:
            return k, ev[k]
    return None, None


def norm_tetra(rec):
    ev = rec["ev"]
    kind, body = tetra_body(ev)
    if not kind:
        return None
    proc = body.get("process", {})
    return {"rx": rec["rx_ns"], "t": ts_ns(ev["time"]), "pod": (proc.get("pod") or {}).get("name"),
            "kind": kind, "bin": proc.get("binary", ""), "parent": (body.get("parent") or {}).get("binary", ""),
            "policy": body.get("policy_name"), "args": body.get("args", []),
            "action": body.get("action"), "label": body.get("policy_name") if kind in ("process_kprobe", "process_lsm") else kind}


def file_path(e):
    for a in e["args"]:
        if "file_arg" in a:
            return a["file_arg"].get("path", "")
        if "linux_binprm_arg" in a:
            return a["linux_binprm_arg"].get("path", "")
    return ""


def runtime_parent(p):
    return "containerd-shim" in p or p.endswith("/runc")


TETRAGON_PREDICATES = {
    "shell": lambda e: e["kind"] == "process_exec" and e["bin"] in SHELLS
    and e["parent"] not in SHELLS and not runtime_parent(e["parent"]),
    "shadow": lambda e: e["policy"] == "detect-file-access" and file_path(e) == "/etc/shadow",
    "binwrite": lambda e: e["policy"] == "detect-file-access" and file_path(e).startswith(BIN_DIRS),
    "outbound": lambda e: e["policy"] == "detect-outbound-connect",
    "revshell": lambda e: e["policy"] == "detect-outbound-connect" and e["bin"] in SHELLS,
    "miner": lambda e: e["kind"] == "process_exec" and e["bin"].startswith(("/tmp/", "/dev/shm/")),
    "kexec": lambda e: e["kind"] == "process_exec" and e["bin"] in SHELLS and runtime_parent(e["parent"]),
}


def attack_worked(c, case, listener):
    """Delivery check: did the attack do exactly what it is meant to do?"""
    name = c["case"]
    if name == "shell":
        return c.get("rc") == 0 and "uid=0(root)" in c.get("stdout", "")
    if name == "shadow":
        return c.get("rc") == 0 and c.get("stdout", "").startswith("root:")
    if name == "binwrite":
        a = c.get("after") or {}
        return c.get("rc") == 0 and a.get("exists") is True and a.get("head") == "pwned\n"
    if name == "outbound":
        return c.get("rc") == 0 and c.get("stdout") == "301"
    if name == "kexec":
        # the TTY echoes what we type, so the marker shows up once even when
        # the shell is killed; a working shell adds its own echo and output
        txt = c.get("stdout", "")
        return "command terminated" not in txt and ("uid=0(root)" in txt or txt.count("rtsec-kexec-ok") >= 2)
    port, marker = {"revshell": (4444, "rtsec-revshell-ok\n"), "miner": (3333, '"method":"login"')}[name]
    return any(l["port"] == port and c["t0_ns"] <= l["accept_ns"] <= c["t1_ns"] + WINDOW_AFTER_NS
               and marker in l["data"] for l in listener)


def detect():
    out = {}
    for d in sorted((R / "detect").glob("*")):
        cfg = d.name
        cases = jl(d / "cases.jsonl")
        listener = jl(d / "listener.jsonl")
        raw = jl(d / "alerts.jsonl", optional=(cfg == "none"))
        norm = norm_falco if cfg.startswith("falco") else norm_tetra
        events = [e for e in (norm(r) for r in raw) if e and e["pod"] == "victim"]
        res = {}
        all_pipe = []
        for name in CASES:
            runs = [c for c in cases if c["case"] == name]
            if len(runs) != 10:
                sys.exit(f"{d}: expected 10 runs of {name}, found {len(runs)}")
            hits, e2e, pipe, labels, worked = 0, [], [], {}, 0
            for c in runs:
                worked += attack_worked(c, name, listener)
                lo, hi = c["t0_ns"], c["t1_ns"] + WINDOW_AFTER_NS
                win = [e for e in events if lo <= e["t"] <= hi]
                if cfg.startswith("tetragon"):
                    win = [e for e in win if TETRAGON_PREDICATES[name](e)]
                elif name != "shell":
                    win = [e for e in win if e["label"] != FALCO_SHELL_RULE]
                if not win:
                    continue
                hits += 1
                first = min(win, key=lambda e: e["rx"])
                e2e.append((first["rx"] - c["t0_ns"]) / 1e6)
                pipe.append((first["rx"] - first["t"]) / 1e6)
                all_pipe.append(pipe[-1])
                for e in win:
                    labels[e["label"]] = labels.get(e["label"], 0) + 1
            res[name] = {
                "runs": len(runs), "attack_worked": worked, "detected": hits,
                "ms_action_to_disk_median": med(e2e), "ms_action_to_disk_max": round(max(e2e), 2) if e2e else None,
                "ms_event_to_disk_median": med(pipe), "ms_event_to_disk_max": round(max(pipe), 2) if pipe else None,
                "labels": labels,
            }
        windows = [(c["t0_ns"], c["t1_ns"] + WINDOW_AFTER_NS) for c in cases]
        outside = {}
        for e in events:
            if not any(lo <= e["t"] <= hi for lo, hi in windows) and (
                    cfg.startswith("falco") or e["kind"] == "process_kprobe"):
                outside[e["label"]] = outside.get(e["label"], 0) + 1
        res["_outside_windows"] = outside
        if all_pipe:
            q = sorted(all_pipe)
            res["_event_to_disk_all_cases_ms"] = {
                "n": len(q), "median": med(q), "p95": round(q[int(0.95 * (len(q) - 1))], 2), "max": round(q[-1], 2),
                "samples": [round(x, 2) for x in q]}
        out[cfg] = res
    return out


def enforce(name="enforce"):
    d = R / name
    if not (d / "meta.json").exists():
        sys.exit(f"{d}: no meta.json (interrupted?)")
    cases = jl(d / "cases.jsonl")
    listener = jl(d / "listener.jsonl")
    events = [e for e in (norm_tetra(r) for r in jl(d / "events.jsonl")) if e and e["pod"] == "victim"]
    groups = {}
    for c in cases:
        groups.setdefault((c["policy"], c["case"]), []).append(c)
    sizes = {len(r) for r in groups.values()}
    if len(sizes) != 1:
        sys.exit(f"{d}: uneven repetitions per policy and case: {sorted(sizes)}")
    out = []
    for (pol, name), runs in groups.items():
        row = {"policy": pol, "case": name, "runs": len(runs), "exit_codes": {}, "output_leaked": 0,
               "file_left": {}, "tcp_accepted": 0, "tcp_bytes_received": 0, "attack_worked": 0,
               "actions_seen": {}, "ms_case_duration_median": med([(c["t1_ns"] - c["t0_ns"]) / 1e6 for c in runs])}
        for c in runs:
            rc = str(c.get("rc"))
            if name == "kexec":
                rc = "137" if "exit code 137" in c.get("stdout", "") else "0"
            row["exit_codes"][rc] = row["exit_codes"].get(rc, 0) + 1
            if name in ("shell", "shadow") and c.get("stdout_len", 0) > 0:
                row["output_leaked"] += 1
            if c.get("after") is not None:
                a = c["after"]
                k = f"size {a['size']}" if a.get("exists") else "absent"
                row["file_left"][k] = row["file_left"].get(k, 0) + 1
            row["attack_worked"] += attack_worked(c, name, listener)
            port = {"revshell": 4444, "miner": 3333}.get(name)
            if port:
                hit = [l for l in listener if l["port"] == port
                       and c["t0_ns"] <= l["accept_ns"] <= c["t1_ns"] + WINDOW_AFTER_NS]
                row["tcp_accepted"] += bool(hit)
                row["tcp_bytes_received"] += sum(l["bytes"] for l in hit)
            for e in events:
                if c["t0_ns"] <= e["t"] <= c["t1_ns"] + WINDOW_AFTER_NS and e.get("action"):
                    row["actions_seen"][e["action"]] = row["actions_seen"].get(e["action"], 0) + 1
        out.append(row)
    return out


def overhead(group="overhead"):
    out = {}
    for cdir in sorted((R / group).glob("*")):
        rounds = []
        for rdir in sorted(cdir.glob("r*")):
            snaps = {(s["phase"], s["at"]): s for s in jl(rdir / "snaps.jsonl")}
            samples = jl(rdir / "samples.jsonl")

            def phase(p):
                a, b = snaps[(p, "start")], snaps[(p, "end")]
                secs = (b["ts_ns"] - a["ts_ns"]) / 1e9
                agent = sum(v["cpu_s"] for v in b["procs"].values()) - sum(v["cpu_s"] for v in a["procs"].values())
                busy = b["host_cpu_ticks"]["busy"] - a["host_cpu_ticks"]["busy"]
                tot = b["host_cpu_ticks"]["total"] - a["host_cpu_ticks"]["total"]
                web = b["pod_cgroups"]["web"]["cpu_s"] - a["pod_cgroups"]["web"]["cpu_s"]
                return {"secs": secs, "agent_cores": agent / secs, "host_busy_cores": 4 * busy / tot,
                        "web_cores": web / secs}

            fixed = json.loads((rdir / "fixed.json").read_text())
            mx = json.loads((rdir / "max.json").read_text())
            pct = {p["Percentile"]: p["Value"] * 1000 for p in fixed["DurationHistogram"]["Percentiles"]}
            ex = json.loads((rdir / "exec.json").read_text())
            sc = json.loads((rdir / "syscall.json").read_text())
            rss = [sum(v["rss_kb"] for v in s["procs"].values()) / 1024 for s in samples]
            main = [sum(v["rss_kb"] for k, v in s["procs"].items() if k in ("falco", "tetragon")) / 1024
                    for s in samples]
            errors = sum(v for k, v in fixed.get("RetCodes", {}).items() if k != "200")
            rounds.append({
                "round": rdir.name,
                "fixed_qps": fixed["ActualQPS"], "fixed_p50_ms": pct[50], "fixed_p99_ms": pct[99],
                # fortio's histogram buckets are 1 ms wide here, so p50/p99 are
                # interpolated inside a bucket; the mean is exact
                "fixed_avg_ms": fixed["DurationHistogram"]["Avg"] * 1000,
                "fixed_over_1ms_pct": 100 * sum(b["Count"] for b in fixed["DurationHistogram"]["Data"]
                                                if b["Start"] >= 0.001) / fixed["DurationHistogram"]["Count"],
                "fixed_non200": errors,
                "max_qps": mx["ActualQPS"],
                "execs_per_s": ex["execs"] / (ex["ns"] / 1e9),
                "dd_rw_pairs_per_s": sc["rw_pairs"] / (sc["ns"] / 1e9),
                "idle_agent_cores": phase("idle")["agent_cores"],
                "fixed_agent_cores": phase("fixed")["agent_cores"],
                "fixed_host_busy_cores": phase("fixed")["host_busy_cores"],
                "max_agent_cores": phase("max")["agent_cores"],
                "max_web_cores": phase("max")["web_cores"],
                "exec_agent_cores": phase("exec")["agent_cores"],
                "syscall_agent_cores": phase("syscall")["agent_cores"],
                "agent_rss_mb_max": max(rss) if rss else 0.0,
                "agent_rss_mb_end": rss[-1] if rss else 0.0,
                "main_agent_rss_mb_max": max(main) if main else 0.0,
            })
        keys = [k for k in rounds[0] if k != "round"]
        out[cdir.name] = {"rounds": rounds,
                          "median": {k: round(st.median(r[k] for r in rounds), 4) for k in keys},
                          "min": {k: round(min(r[k] for r in rounds), 4) for k in keys},
                          "max": {k: round(max(r[k] for r in rounds), 4) for k in keys}}
    return out


def noise():
    """Alerts during the overhead rounds, where we ran no attacks at all."""
    out = {}
    for cdir in sorted(list((R / "overhead").glob("*")) + list((R / "overhead-extra").glob("*"))):
        per = []
        for rdir in sorted(cdir.glob("r*")):
            f = rdir / "alert-counts.txt"
            if not f.exists():
                continue
            rows = []
            for line in f.read_text().splitlines():
                n, rec = line.strip().split(" ", 1)
                rows.append({"n": int(n), **json.loads(rec)})
            per.append({"round": rdir.name, "rows": rows})
        if per:
            out[f"{cdir.parent.name}/{cdir.name}"] = per
    return out


def check_stamps():
    """Refuse to summarise interrupted runs or a set recorded with different code."""
    for group, pattern in (("detect", "*"), ("overhead", "*/r*"), ("overhead-extra", "*/r*")):
        if not (R / group).exists():
            continue
        dirs = [d for d in (R / group).glob(pattern) if d.is_dir()]
        missing = [str(d) for d in dirs if not (d / "meta.json").exists()]
        if missing:
            sys.exit(f"interrupted runs (no meta.json): {missing}")
        shas = {json.loads((d / "meta.json").read_text())["code_sha"] for d in dirs}
        if len(shas) > 1:
            sys.exit(f"{group}: runs from different code versions: {sorted(shas)}")


if __name__ == "__main__":
    check_stamps()
    summary = {"detect": detect(), "enforce": enforce() if (R / "enforce").exists() else [],
               "enforce_lsm": enforce("enforce-lsm") if (R / "enforce-lsm").exists() else [],
               "overhead": overhead() if (R / "overhead").exists() else {},
               "overhead_extra": overhead("overhead-extra") if (R / "overhead-extra").exists() else {},
               "noise": noise()}
    (R / "summary").mkdir(exist_ok=True)
    (R / "summary" / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")

    md = ["# Summary", "", "Generated by analysis/summarize.py from the raw files in results/.", ""]
    md += ["## Detection (detected / runs; attack worked / runs)", "",
           "| case | " + " | ".join(summary["detect"]) + " |",
           "| --- |" + " --- |" * len(summary["detect"])]
    for name in CASES:
        cells = []
        for cfg, res in summary["detect"].items():
            r = res[name]
            lat = f", {r['ms_action_to_disk_median']} ms" if r["ms_action_to_disk_median"] is not None else ""
            cells.append(f"{r['detected']}/{r['runs']} (worked {r['attack_worked']}){lat}")
        md.append(f"| {name} | " + " | ".join(cells) + " |")
    md += ["", "Alerts outside every case window (harness cleanup and background):", ""]
    for cfg, res in summary["detect"].items():
        md.append(f"- {cfg}: {res['_outside_windows'] or 'none'}")
    md += ["", "Event time to alert on disk, first alert of every detected case:", ""]
    for cfg, res in summary["detect"].items():
        if "_event_to_disk_all_cases_ms" in res:
            stats = {k: v for k, v in res["_event_to_disk_all_cases_ms"].items() if k != "samples"}
            md.append(f"- {cfg}: {stats}")
    md += ["", "## Enforcement (Tetragon)", "",
           "| policy | case | runs | exit codes | output leaked | file left | TCP accepted | bytes to attacker | attack worked |",
           "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in summary["enforce"] + summary["enforce_lsm"]:
        md.append(f"| {r['policy']} | {r['case']} | {r['runs']} | {r['exit_codes']} | {r['output_leaked']} | "
                  f"{r['file_left'] or '-'} | {r['tcp_accepted']} | {r['tcp_bytes_received']} | {r['attack_worked']} |")
    for title, grp in (("Overhead (median of 3 rounds)", summary["overhead"]),
                       ("Overhead, second session (median of 2 rounds)", summary["overhead_extra"])):
        if not grp:
            continue
        keys = list(next(iter(grp.values()))["median"])
        md += ["", f"## {title}", "", "| metric | " + " | ".join(grp) + " |", "| --- |" + " --- |" * len(grp)]
        for k in keys:
            md.append(f"| {k} | " + " | ".join(f"{v['median'][k]:.3f}" for v in grp.values()) + " |")
    (R / "summary" / "summary.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))
