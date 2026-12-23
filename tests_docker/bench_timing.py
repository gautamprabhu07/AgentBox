#!/usr/bin/python3 -I
"""Optional local timing benchmark (not a test). Harmless workloads only.

    python3 -I tests_docker/bench_timing.py --mode short --n 1 --repeats 3        # alone
    python3 -I tests_docker/bench_timing.py --mode short --n 3 --repeats 3        # three at once
    python3 -I tests_docker/bench_timing.py --mode b2 --repeats 3 [--observe poll] # the Phase 5 B2 case

All times come from one parent process using time.monotonic_ns() (CLOCK_MONOTONIC is system wide, so the
children's own marks in their traces share its timebase). One waiter thread per child records that child's exit
the moment it happens; nothing is measured by a later wait. Missing marks print "-", never 0.
--observe none|poll: `poll` runs the heavier `docker ps` poller from the Phase 5 test, `none` relies on the
per-run [create..removal] intervals from the traces to prove overlap with no polling at all.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tests_docker.test_concurrent_agents import Observer, policy_yaml, py, rd, sh, wr  # noqa: E402

PHASES = [("start_enter", "create_done", "create"),
          ("create_done", "start_done", "start"), ("start_done", "inspect_done", "inspect"),
          ("inspect_done", "preflight_done", "exec preflight+selftest"), ("preflight_done", "seed_done", "seed"),
          ("seed_done", "first_dispatch", "-> first dispatch"), ("close_enter", "removal_done", "docker rm"),
          ("removal_done", "absence_confirmed", "confirm absent"), ("absence_confirmed", "close_done", "-> close done")]


def ns_ms(a, b):
    return "-" if a is None or b is None else f"{(b - a) / 1e6:8.0f}"


# name, start mark, end mark. Marks come from trace["timing"] and trace["sandbox"]["phases_ns"], plus the parent's own
# spawn and observed exit. The groups do not cover the gaps between them, so they need not add up to the total.
GROUPS = [("inputs", "process_started_ns", "inputs_loaded_ns"), ("container startup", "start_enter", "preflight_done"),
          ("workspace init", "preflight_done", "seed_done"), ("execution", "first_dispatch", "last_invoke_return"),
          ("cleanup", "close_enter", "close_done"), ("total process", "spawn", "exit")]


def grouped(marks):
    """One line per run; "-" for a phase that was never reached. `past deadline` is negative inside the budget."""
    parts = [f"{name}={ns_ms(marks.get(a), marks.get(b)).strip()}" for name, a, b in GROUPS]
    return "  ".join(parts) + f"  past deadline={ns_ms(marks.get('deadline_ns'), marks.get('exit')).strip()}"


def environment():
    try:
        server = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"], capture_output=True, text=True,
                                timeout=20).stdout.strip() or "unavailable"
    except (OSError, subprocess.TimeoutExpired):
        server = "unavailable"
    u = os.uname()
    return (f"environment: python {sys.version.split()[0]}, docker server {server}, {u.sysname} {u.release}, "
            f"{os.cpu_count()} CPUs; clock: time.monotonic_ns, milliseconds")


def psi():
    out = {}
    for k in ("cpu", "memory", "io"):
        try:
            with open(f"/proc/pressure/{k}") as fh:
                for line in fh:
                    kind, rest = line.split(" ", 1)
                    out[f"{k}.{kind}"] = int(dict(x.split("=") for x in rest.split())["total"])
        except OSError:
            pass
    return out


class Child:
    def __init__(self, root, name, script, policy, files):
        self.name = name
        self.dir = os.path.join(root, f"bench {name} dir")
        os.mkdir(self.dir)
        self.trace_path = os.path.join(self.dir, "trace.json")
        with open(os.path.join(self.dir, "task.json"), "w") as fh:
            json.dump({"task": name, "workspace_files": files, "script": script}, fh)
        with open(os.path.join(self.dir, "policy.yaml"), "w") as fh:
            fh.write(policy)
        self.spawn_ns = self.exit_ns = None
        self.rc = None

    def launch(self):
        self.spawn_ns = time.monotonic_ns()
        self.proc = subprocess.Popen([os.path.join(ROOT, "agentbox"), "run", "--task", "task.json", "--policy", "policy.yaml",
                                      "--out", "trace.json"], cwd=self.dir, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        threading.Thread(target=self._wait, daemon=True).start()  # one observer per child: exit time is exact

    def _wait(self):
        self.rc = self.proc.wait()
        self.exit_ns = time.monotonic_ns()

    def trace(self):
        with open(self.trace_path) as fh:
            return json.load(fh)


def workload(mode, i):
    files = {"data.txt": f"seed-{i}\n"}
    if mode == "short":
        return [rd("data.txt"), wr("out.txt", f"v{i}\n"), rd("out.txt")], policy_yaml(5, 120), files
    if i == 0:  # b2: T expires mid-command; U and V outlive it
        return [py("print('began', flush=True)\nimport time\ntime.sleep(60)"), sh("cat data.txt")], policy_yaml(5, 36), files
    return [py("import time; time.sleep(38); print('x')"), rd("data.txt"), sh("cat data.txt")], policy_yaml(6, 150), files


def trial(mode, n, observe, label):
    with tempfile.TemporaryDirectory(prefix="agentbox bench ") as root:
        kids = [Child(root, f"{'TUV'[i] if mode == 'b2' else 'abc'[i]}", *workload(mode, i)) for i in range(n)]
        obs = Observer() if observe == "poll" else None
        before = psi()
        if obs:
            obs.snapshot()
            obs.start()
        for k in kids:
            k.launch()
        deadline = time.monotonic() + 300
        while any(k.exit_ns is None for k in kids) and time.monotonic() < deadline:
            time.sleep(0.05)
        if obs:
            obs.stop_event.set()
            obs.join(10)
        after = psi()
        res = []
        for k in kids:
            tr = k.trace()
            res.append((k, tr))
        print(f"\n=== {label}  mode={mode} n={n} observe={observe}")
        for k, tr in res:
            sb, tm = tr.get("sandbox") or {}, tr.get("timing") or {}
            ph = dict(sb.get("phases_ns") or {})
            wall = (k.exit_ns - k.spawn_ns) / 1e9
            line = f"{k.name}: status={tr['status']} rc={k.rc} wall(observed)={wall:.2f}s"
            if mode == "b2" and k.name == "T":
                line += f"  OVER_BUDGET={wall - tr['max_seconds']:+.2f}s"
            print(line)
            print("   phases (ms): " + grouped({**tm, **ph, "spawn": k.spawn_ns, "exit": k.exit_ns}))
            row = [("spawn->process_started", ns_ms(k.spawn_ns, tm.get("process_started_ns")))]
            row.append(("inputs", ns_ms(tm.get("process_started_ns"), tm.get("inputs_loaded_ns"))))
            row.append(("loaded->start_enter", ns_ms(tm.get("inputs_loaded_ns"), ph.get("start_enter"))))
            row += [(name, ns_ms(ph.get(a), ph.get(b))) for a, b, name in PHASES[:6]]
            if "last_invoke_return" in ph:
                row.append(("first dispatch->last invoke return", ns_ms(ph.get("first_dispatch"), ph.get("last_invoke_return"))))
                if tm.get("deadline_ns"):
                    row.append(("deadline->last_invoke_return", ns_ms(tm["deadline_ns"], ph["last_invoke_return"])))
                row.append(("last_invoke_return->close_enter", ns_ms(ph.get("last_invoke_return"), ph.get("close_enter"))))
            row += [(name, ns_ms(ph.get(a), ph.get(b))) for a, b, name in PHASES[6:]]
            row.append(("close_done->run_returned", ns_ms(ph.get("close_done"), tm.get("run_returned_ns"))))
            row.append(("run_returned->emit", ns_ms(tm.get("run_returned_ns"), tm.get("trace_emit_start_ns"))))
            row.append(("emit->observed exit (waiter wake-up, not the exact kernel exit)", ns_ms(tm.get("trace_emit_start_ns"), k.exit_ns)))
            print("   " + "  ".join(f"{n}={v.strip()}" for n, v in row))
            ld = sb.get("last_dispatch_ns") or {}
            if ld:
                g = ld.get
                last = [r for r in tr["steps"] if r["type"] == "tool_result"][-1]
                print("   last shell dispatch (ms): sent->helper_recv=%s  recv->kill=%s  kill->helper_reply=%s  helper_reply->host_reply=%s"
                      "  host_sent->host_reply=%s  timeout_source=%s" % (
                          ns_ms(g("host_sent_ns"), g("helper_recv_ns")).strip(), ns_ms(g("helper_recv_ns"), g("killed_ns")).strip(),
                          ns_ms(g("killed_ns"), g("helper_reply_ns")).strip(), ns_ms(g("helper_reply_ns"), g("host_reply_ns")).strip(),
                          ns_ms(g("host_sent_ns"), g("host_reply_ns") or g("host_timeout_ns")).strip(), last.get("timeout_source", "-")))
        if n > 1:  # overlap proven on one timebase from the runs' own marks: no polling needed
            spans = [(p["create_done"], p["removal_done"]) for _, tr in res if (p := (tr.get("sandbox") or {}).get("phases_ns")) and "removal_done" in p and "create_done" in p]
            if len(spans) == n:
                lo, hi = max(s[0] for s in spans), min(s[1] for s in spans)
                print(f"existence overlap: all {n} containers EXISTED together (create_done..removal_done, from the runs' own marks) for {(hi - lo) / 1e9:.2f}s; this is not evidence that they were all RUNNING" if hi > lo else "existence overlap: NONE")
            if obs:
                ids = {tr["sandbox"]["run_id"] for _, tr in res if tr.get("sandbox")}
                seen = [t for t, s in obs.snapshots if ids <= s]
                print(f"poller (docker ps lists RUNNING containers): all {n} seen running together in {len(seen)} of {len(obs.snapshots)} polls")
        d = {k: after.get(k, 0) - before.get(k, 0) for k in after}
        print("PSI deltas over the trial (WSL2 VM-wide, µs stalled; Docker Desktop shares this kernel): "
              + " ".join(f"{k}={v / 1000:.0f}ms" for k, v in d.items()))
        return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["short", "b2"], default="short")
    ap.add_argument("--n", type=int, default=1)
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--observe", choices=["none", "poll"], default="none")
    a = ap.parse_args()
    if a.mode == "b2":
        a.n = 3
    print(environment())
    for r in range(a.repeats):
        trial(a.mode, a.n, a.observe, f"trial {r + 1}/{a.repeats}" + (" (first start after a pause)" if r == 0 else " (repeat start)"))


if __name__ == "__main__":
    main()
