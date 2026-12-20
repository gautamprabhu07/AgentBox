"""Part A4 through the REAL CLI: three separate ./agentbox run processes at the same time.

Run on its own (about a minute):

    python3 -I -W error::ResourceWarning -m unittest discover -s tests_docker -t . -p 'test_concurrent_agents.py' -v

Evidence of overlap is a single external observation: a poller lists the running containers that carry
AgentBox's own label and records which run-label values it sees together. Afterwards only the three
run IDs found in the three finished traces are kept; nothing else on the machine is looked at.
"""
import json
import os
import secrets
import shlex
import signal
import subprocess
import tempfile
import threading
import time
import unittest

from agentbox_core.dockerio import Allowance, DockerCli
from tests_docker.test_real_docker import LAUNCHER, READY

TABLES = []
SLEEP_TEMPLATE = "import time; time.sleep({s}); print(open('out.txt').read().upper(), end='')"


def sh(command):
    return {"tool_call": {"name": "shell", "args": {"command": command}}}


def py(code):
    return sh("python3 -c " + shlex.quote(code))


def rd(path):
    return {"tool_call": {"name": "read_file", "args": {"path": path}}}


def wr(path, content):
    return {"tool_call": {"name": "write_file", "args": {"path": path, "content": content}}}


def policy_yaml(calls, seconds, allowed=("read_file", "write_file", "shell"), commands=("python3", "cat", "grep")):
    return ("tools:\n  allowed: [%s]\n  shell:\n    allowed_commands: [%s]\nbudget:\n  max_tool_calls: %d\n  max_seconds: %s\n"
            % (", ".join(allowed), ", ".join(commands), calls, seconds))


class Agent:
    def __init__(self, root, name, script, policy, files):
        self.name = name
        self.token = secrets.token_hex(6)
        self.dir = os.path.join(root, f"agent {name} dir")  # spaces on purpose
        os.mkdir(self.dir)
        self.task_path = os.path.join(self.dir, "my task.json")
        self.policy_path = os.path.join(self.dir, "my policy.yaml")
        self.trace_path = os.path.join(self.dir, "my trace.json")
        script = json.loads(json.dumps(script).replace("@TOKEN@", self.token))
        files = {k: v.replace("@TOKEN@", self.token).replace("@NAME@", name) for k, v in files.items()}
        with open(self.task_path, "w") as fh:
            json.dump({"task": f"agent {name}", "workspace_files": files, "script": script}, fh)
        with open(self.policy_path, "w") as fh:
            fh.write(policy)
        self.proc = None
        self.t_start = self.t_end = None
        self.trace = None

    def launch(self):
        self.t_start = time.monotonic()
        self.proc = subprocess.Popen([LAUNCHER, "run", "--task", self.task_path, "--policy", self.policy_path,
                                      "--out", self.trace_path], cwd=self.dir, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        # One waiter per child: t_end is stamped by the thread that is blocked on THIS child, the moment it is
        # observed to exit. (Waiting for the children one after another would stamp a later child only after the
        # earlier ones had been waited for.) It is the observed exit, not the kernel's exact exit time.
        self.out = self.err = ""
        self._waiter = threading.Thread(target=self._wait, daemon=True)
        self._waiter.start()

    def _wait(self):
        try:
            self.out, self.err = self.proc.communicate()
        finally:
            self.t_end = time.monotonic()

    def finish(self, timeout):
        self._waiter.join(timeout)
        if self._waiter.is_alive():
            raise subprocess.TimeoutExpired(self.proc.args, timeout)
        with open(self.trace_path) as fh:
            self.trace = json.load(fh)
        return self.trace

    @property
    def results(self):
        return [s for s in self.trace["steps"] if s["type"] == "tool_result"]

    @property
    def run_id(self):
        return self.trace["sandbox"]["run_id"]


class Observer(threading.Thread):
    """Polls the labelled running containers; keeps (time, set-of-run-labels) snapshots."""

    def __init__(self):
        super().__init__(daemon=True)
        self.snapshots = []
        self.stop_event = threading.Event()
        self.cli = DockerCli()

    def snapshot(self):
        r = self.cli.run(["ps", "--filter", "label=org.agentbox.sandbox=1", "--format", '{{.Label "org.agentbox.run"}}'],
                         Allowance(15))
        labels = frozenset(r.stdout.decode().split())
        self.snapshots.append((time.monotonic(), labels))
        return labels

    def run(self):
        while not self.stop_event.is_set():
            try:
                self.snapshot()
            except Exception:  # noqa: BLE001 - diagnostics only
                pass
            self.stop_event.wait(0.3)


@unittest.skipUnless(READY, "Docker or the sandbox image is not ready: run ./setup.sh")
class ConcurrentAgents(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory(prefix="agentbox three agents ")
        self.addCleanup(self._t.cleanup)
        self.agents = []
        self.observer = Observer()
        self.addCleanup(self._teardown)

    def _teardown(self):
        self.observer.stop_event.set()
        for a in self.agents:
            if a.proc is not None and a.proc.poll() is None:
                a.proc.kill()
                a.proc.wait()
        cli = DockerCli()
        for a in self.agents:  # only our own three run ids, by exact name
            if a.trace and a.trace.get("sandbox"):
                self.assertTrue(self.absent(cli, a.run_id), f"agent {a.name}: container still exists")

    @staticmethod
    def absent(cli, run_id):
        r = cli.run(["container", "inspect", "--format", "{{.Id}}", f"agentbox-{run_id}"], Allowance(20))
        return r.returncode != 0 and b"no such" in r.stderr.lower()

    def make(self, name, script, policy, files):
        a = Agent(self._t.name, name, script, policy, files)
        self.agents.append(a)
        return a

    def diagnostics(self):
        return "\n".join(f"--- {a.name}: rc={a.proc.returncode if a.proc else None}\n{(getattr(a, 'err', '') or '')[-800:]}"
                         for a in self.agents)

    def run_all(self, limit=240):
        self.observer.snapshot()
        self.observer.start()
        for a in self.agents:
            a.launch()
        try:
            for a in self.agents:
                a.finish(timeout=max(1, limit - (time.monotonic() - a.t_start)))
        except subprocess.TimeoutExpired:
            self.fail("agent timed out\n" + self.diagnostics())
        finally:
            self.observer.stop_event.set()
            self.observer.join(10)

    def together(self):
        """Largest snapshot containing all three of this test's run ids, if any."""
        ids = {a.run_id for a in self.agents}
        return [(t, s & ids) for t, s in self.observer.snapshots if ids <= s]

    def table(self, title, rows):
        TABLES.append((title, rows))

    # ------------------------------------------------------------------ scenario A
    def test_a_three_agents_complete_with_their_own_files_and_budgets(self):
        files = {"data.txt": "seed-@NAME@-@TOKEN@\n"}
        specs = [("A", 8, 150, "A"), ("B", 6, 120, "B"), ("C", 10, 180, "C")]
        for name, calls, seconds, _ in specs:
            script = [rd("data.txt"), wr("out.txt", f"value-{name}-@TOKEN@\n"),
                      py(SLEEP_TEMPLATE.format(s=6)),                      # bounded wait: makes overlap observable
                      sh("grep -c value out.txt"), rd("out.txt")]
            self.make(name, script, policy_yaml(calls, seconds), files)
        t0 = time.monotonic()
        self.run_all()
        wall = time.monotonic() - t0
        peers = {a.name: [b.token for b in self.agents if b is not a] for a in self.agents}
        rows = []
        for a, (name, calls, seconds, _) in zip(self.agents, specs):
            tr = a.trace
            self.assertEqual((a.proc.returncode, tr["status"]), (0, "completed"), self.diagnostics())
            expected = [f"seed-{name}-{a.token}\n", f"Wrote {len(f'value-{name}-{a.token}') + 1} bytes to out.txt",
                        f"VALUE-{name}-{a.token.upper()}\n".replace(a.token.upper(), a.token.upper()), "1\n",
                        f"value-{name}-{a.token}\n"]
            expected[2] = f"value-{name}-{a.token}\n".upper()
            self.assertEqual([r["result"] for r in a.results], expected)
            self.assertTrue(all(r["ok"] and r["executed"] for r in a.results))
            self.assertEqual((tr["calls_used"], tr["max_tool_calls"], tr["max_seconds"]), (5, calls, float(seconds)))
            self.assertEqual([s["step"] for s in tr["steps"]], list(range(1, len(tr["steps"]) + 1)))
            self.assertFalse(tr["executor"]["simulated"])
            self.assertTrue(tr["sandbox"]["removed"])
            blob = json.dumps(tr).lower()
            for other in peers[a.name]:
                self.assertNotIn(other, blob)                              # no peer content anywhere in this trace
            first = next(s for s in tr["steps"] if s["type"] == "tool_call")["elapsed_ms"] / 1000
            rows.append((a.run_id[:8], tr["status"], f"{a.t_end - a.t_start:.1f}s", tr["calls_used"], "yes", f"yes (1st call at {first:.1f}s)"))
        self.assertEqual(len({a.run_id for a in self.agents}), 3)
        self.assertEqual(len({a.trace["sandbox"]["container_id"] for a in self.agents}), 3)
        seen = self.together()
        self.assertTrue(seen, "no single observation saw all three of this test's containers running at once")
        first, last = seen[0][0], seen[-1][0]
        self.table(f"A: three agents complete (wall {wall:.1f}s; all three containers seen running together in "
                   f"{len(seen)} polls spanning {last - first:.1f}s)", rows)
        cli = DockerCli()
        for a in self.agents:
            self.assertTrue(self.absent(cli, a.run_id))

    # ------------------------------------------------------------------ scenario B
    def test_b_cancel_one_agent_the_other_two_keep_working(self):
        files = {"data.txt": "seed-@NAME@-@TOKEN@\n"}
        x = self.make("X", [py("open('x-started-@TOKEN@', 'w').write('1')\nimport time\ntime.sleep(90)"), sh("cat data.txt")],
                      policy_yaml(5, 150), files)
        y = self.make("Y", [py("import time; time.sleep(14); print('y-awake')"), wr("data.txt", "OVERWRITE"),
                            rd("data.txt"), sh("rm -rf data.txt"), sh("cat data.txt")],
                      policy_yaml(5, 150, allowed=("read_file", "shell"), commands=("python3", "cat")), files)
        z = self.make("Z", [py("import time; time.sleep(12); print('z-awake')"), wr("z-@TOKEN@.txt", "z-value-@TOKEN@\n"),
                            rd("z-@TOKEN@.txt"), rd("data.txt")],
                      policy_yaml(3, 120), files)
        self.observer.snapshot()
        self.observer.start()
        for a in self.agents:
            a.launch()
        cli = DockerCli()
        x_cid = None
        try:
            end = time.monotonic() + 90
            while time.monotonic() < end and x_cid is None:       # observe that X's command is really running
                ids = cli.run(["ps", "-q", "--filter", "label=org.agentbox.sandbox=1"], Allowance(20)).stdout.decode().split()
                for cid in ids:
                    listing = cli.run(["exec", cid, "/bin/ls", "/work"], Allowance(20)).stdout.decode()
                    if f"x-started-{x.token}" in listing:
                        x_cid = cid
                time.sleep(0.25)
            self.assertIsNotNone(x_cid, "X's command never started\n" + self.diagnostics())
            t_signal = time.monotonic()
            x.proc.send_signal(signal.SIGTERM)
            x.finish(timeout=60)
            t_x_exit = time.monotonic()
            after_x = self.observer.snapshot()                    # X is gone; are the other two still alive?
            for a in (y, z):
                a.finish(timeout=200)
        finally:
            self.observer.stop_event.set()
            self.observer.join(10)
        # X: cancellation (not a budget), uncertain in-flight command, nothing dispatched afterwards
        self.assertEqual((x.proc.returncode, x.trace["status"]), (143, "stopped"))
        self.assertEqual(x.trace["interrupt"]["by"], "SIGTERM")
        xr = x.results
        self.assertEqual(len(xr), 1)
        self.assertEqual((xr[0]["ok"], xr[0]["executed"], xr[0]["execution"], xr[0]["interrupted"]), (False, True, "uncertain", True))
        self.assertEqual(sum(1 for s in x.trace["steps"] if s["type"] == "tool_call"), 1)
        self.assertIn("were not rolled back", xr[0]["result"])           # honest: no rollback is claimed or done
        self.assertNotIn("exit_code", xr[0])                             # and no result is invented for it
        self.assertTrue(x.trace["sandbox"]["removed"])
        self.assertIn(y.run_id, after_x)                          # right after X exited, both survivors were running
        self.assertIn(z.run_id, after_x)
        self.assertNotIn(x.run_id, after_x)
        # Y: different policy (no write tool, no rm), 5 calls: a blocked write and a blocked rm cost one call each
        self.assertEqual(y.trace["status"], "completed")
        yr = y.results
        self.assertEqual([r["executed"] for r in yr], [True, False, True, False, True])
        self.assertEqual(yr[2]["result"], f"seed-Y-{y.token}\n")                    # the blocked write changed nothing
        self.assertEqual(yr[4]["result"], f"seed-Y-{y.token}\n")                    # the blocked rm changed nothing
        self.assertIn("[tool.not_allowed]", yr[1]["result"])
        self.assertIn("[shell.not_allowed]", yr[3]["result"])
        self.assertEqual(y.trace["calls_used"], 5)
        # Z: its own, smaller call budget: exhaustion is a different status from X's cancellation
        self.assertEqual(z.trace["status"], "budget_exceeded")
        self.assertEqual(z.trace["calls_used"], 3)
        self.assertEqual([r["result"] for r in z.results][1:], [f"Wrote {len('z-value-' + z.token) + 1} bytes to z-{z.token}.txt",
                                                                f"z-value-{z.token}\n"])
        self.assertEqual(sum(1 for s in z.trace["steps"] if s["type"] == "tool_call"), 3)  # the 4th turn was never dispatched
        for a in (y, z):  # the survivors acted AFTER X was stopped: compare each run's own clock to the external one
            last = a.results[-1]
            self.assertGreater(a.t_start + last["elapsed_ms"] / 1000.0, t_x_exit)
            self.assertNotIn(x.token, json.dumps(a.trace))
        self.assertNotIn(y.token, json.dumps(z.trace))
        self.assertNotIn(z.token, json.dumps(y.trace))
        rows = [(a.run_id[:8], f"{a.name}: {a.trace['status']}", f"{a.t_end - a.t_start:.1f}s", a.trace["calls_used"],
                 "n/a" if a is x else "yes", "yes" if a.trace["sandbox"]["removed"] else "NO") for a in (x, y, z)]
        self.table(f"B: X cancelled by SIGTERM {t_x_exit - t_signal:.2f}s to exit; Y and Z kept running and finished", rows)

    def test_b2_deadline_expiry_in_one_agent_during_a_command_while_two_others_run(self):
        files = {"data.txt": "seed-@NAME@-@TOKEN@\n"}
        t = self.make("T", [py("print('began', flush=True)\nimport time\ntime.sleep(60)"), sh("cat data.txt")],
                      policy_yaml(5, 36), files)  # generous: three cold starts at once take ~10 s
        u = self.make("U", [py("import time; time.sleep(38); print('u')"), rd("data.txt"), sh("cat data.txt")],
                      policy_yaml(6, 150), files)
        v = self.make("V", [py("import time; time.sleep(38); print('v')"), rd("data.txt"), sh("cat data.txt")],
                      policy_yaml(9, 150, commands=("python3", "cat")), files)
        self.run_all()
        tr = t.trace
        self.assertEqual((t.proc.returncode, tr["status"]), (0, "budget_exceeded"), self.diagnostics())
        tres = t.results
        self.assertEqual(len(tres), 1)
        self.assertIn("began", tres[0]["result"], json.dumps(tres[0]) + " | tcalls=" + json.dumps([s.get("elapsed_ms") for s in tr["steps"]]))  # the command really ran
        self.assertTrue(tres[0]["after_deadline"])
        self.assertEqual(sum(1 for s in tr["steps"] if s["type"] == "tool_call"), 1)  # `cat` never dispatched
        over = (t.t_end - t.t_start) - 36
        detail = (f"result recorded at {tres[0]['elapsed_ms'] / 1000:.2f}s of run time, run_agent finished (after teardown) at "
                  f"{tr['elapsed_ms'] / 1000:.2f}s, process exit at {t.t_end - t.t_start:.2f}s external")
        self.table("B2 timing breakdown (deadline 36.00s)", [(detail, "", "", "", "", "")])
        self.assertLess(over, 5.0, "more than five seconds over budget: " + detail)
        for a in (u, v):
            self.assertEqual(a.trace["status"], "completed")
            last = a.results[-1]  # the survivors worked AFTER T had already stopped (external clock vs their own)
            self.assertGreater(a.t_start + last["elapsed_ms"] / 1000.0, t.t_end)
            self.assertEqual(a.results[1]["result"], f"seed-{a.name}-{a.token}\n")
            self.assertEqual(a.results[2]["result"], f"seed-{a.name}-{a.token}\n")
        self.assertTrue(self.together())
        rows = [(a.run_id[:8], f"{a.name}: {a.trace['status']}", f"{a.t_end - a.t_start:.1f}s", a.trace["calls_used"],
                 "yes" if a is not t else "n/a", "yes" if a.trace["sandbox"]["removed"] else "NO") for a in (t, u, v)]
        self.table(f"B2: T hit its 36 s deadline mid-command; finished {over:.2f}s over (command_ms={tres[0].get('command_ms')}, "
                   f"all through teardown); U and V completed", rows)


def tearDownModule():
    for title, rows in TABLES:
        print(f"\n--- {title}")
        print(f"{'run':<9}{'status':<24}{'wall':<8}{'calls':<6}{'readback':<9}{'cleaned'}")
        for r in rows:
            print(f"{r[0]:<9}{r[1]:<24}{r[2]:<8}{r[3]!s:<6}{r[4]:<9}{r[5]}")


if __name__ == "__main__":
    unittest.main()
