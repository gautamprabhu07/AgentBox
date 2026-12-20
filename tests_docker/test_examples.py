"""The tracked examples work from the checkout exactly as the README says (real CLI, real Docker)."""
import hashlib
import json
import os
import subprocess
import tempfile
import unittest

from agentbox_core.compare import compare_trace
from agentbox_core.dockerio import Allowance, DockerCli
from agentbox_core.loader import load_policy
from tests_docker.test_real_docker import LAUNCHER, READY, ROOT


@unittest.skipUnless(READY, "Docker or the sandbox image is not ready: run ./setup.sh")
class Examples(unittest.TestCase):
    def run_example(self, policy):
        with tempfile.TemporaryDirectory(prefix="agentbox example dir ") as d:
            out = os.path.join(d, "trace out.json")
            p = subprocess.run([LAUNCHER, "run", "--task", os.path.join(ROOT, "examples", "task.json"),
                                "--policy", os.path.join(ROOT, "examples", policy), "--out", out],
                               cwd=d, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180)
            with open(out) as fh:
                return p, json.load(fh)

    def test_noninteractive_example_runs_every_call(self):
        p, tr = self.run_example("policy.yaml")
        self.assertEqual((p.returncode, tr["status"], tr["calls_used"]), (0, "completed", 6))
        res = [s for s in tr["steps"] if s["type"] == "tool_result"]
        self.assertEqual(res[1]["result"], "2:beta\n")
        self.assertEqual(res[3]["result"], "3 lines, first: alpha\n")
        self.assertEqual((res[4]["ok"], res[4]["exit_code"]), (False, 1))
        self.assertEqual(res[5]["result"], "Wrote 7 bytes to report/final.md")
        self.assertTrue(tr["sandbox"]["removed"])

    def test_approval_example_without_a_terminal_executes_nothing_gated(self):
        p, tr = self.run_example("policy-approval.yaml")
        self.assertEqual((p.returncode, tr["status"]), (0, "completed"))
        res = {s["call_id"]: s for s in tr["steps"] if s["type"] == "tool_result"}
        gated = [1, 2, 3, 5, 6]  # every shell call and the write
        self.assertTrue(all(res[i]["executed"] is False for i in gated))
        self.assertEqual((res[4]["executed"], res[4]["ok"]), (True, False))  # read_file is not gated; summary.txt was never made
        self.assertEqual({a["outcome"] for a in tr["steps"] if a["type"] == "approval"}, {"unavailable"})


@unittest.skipUnless(READY, "Docker or the sandbox image is not ready: run ./setup.sh")
class PolicyChangeDemo(unittest.TestCase):
    """What `compare` predicts for a stricter policy versus what a separate, real run under it does.

    Two real runs of the tracked example and one offline comparison. Nothing is replayed from a trace, nothing is
    simulated, and the comparison never executes anything."""

    def agentbox(self, *args, cwd, hide_docker=False):
        env = {"PATH": "/nonexistent", "HOME": cwd, "LANG": "C.UTF-8"} if hide_docker else None
        return subprocess.run([LAUNCHER, *args], cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=180, env=env)

    @staticmethod
    def load(path):
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)

    @staticmethod
    def sha(path):
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()

    def absent(self, run_id):
        r = DockerCli().run(["container", "inspect", "--format", "{{.Id}}", f"agentbox-{run_id}"], Allowance(20))
        return r.returncode != 0 and b"no such" in r.stderr.lower()

    def test_comparison_predicts_the_decisions_and_a_real_run_shows_the_workspace_effect(self):
        task = os.path.join(ROOT, "examples", "task.json")
        loose, strict = (os.path.join(ROOT, "examples", n) for n in ("policy.yaml", "policy-review.yaml"))
        with tempfile.TemporaryDirectory(prefix="agentbox demo dir ") as d:       # private (0700), with a space
            base, review = os.path.join(d, "baseline trace.json"), os.path.join(d, "review trace.json")

            # A. a fresh baseline under the permissive policy
            p = self.agentbox("run", "--task", task, "--policy", loose, "--out", base, cwd=d)
            self.assertEqual(p.returncode, 0, p.stderr)
            b = self.load(base)
            self.assertEqual((b["status"], b["calls_used"]), ("completed", 6))
            bres = {s["call_id"]: s for s in b["steps"] if s["type"] == "tool_result"}
            self.assertEqual(sorted(bres), [1, 2, 3, 4, 5, 6])                    # six calls, the run continued past the failure
            self.assertEqual(bres[3]["result"], "")                                # python3 summarise.py wrote summary.txt (no output)
            self.assertTrue(bres[4]["ok"] and bres[4]["result"] == "3 lines, first: alpha\n")   # ...and it was read back
            self.assertEqual((bres[5]["ok"], bres[5]["executed"], bres[5]["exit_code"]), (False, True, 1))   # ordinary failure
            self.assertEqual(b["steps"][-1]["type"], "llm")                        # the script reached its final text
            self.assertTrue(b["sandbox"]["removed"])

            # B. the offline comparison: read-only, no Docker CLI visible to that process
            before = self.sha(base)
            q = self.agentbox("compare", "--trace", base, "--policy", strict, cwd=d, hide_docker=True)
            self.assertEqual((q.returncode, q.stderr), (0, ""))
            self.assertEqual(self.sha(base), before)                               # the baseline is byte-identical
            cmp = compare_trace(b, load_policy(strict))
            predicted = {c.number: c.proposed for c in cmp.calls}
            self.assertEqual(cmp.first_change, 1)
            self.assertTrue(cmp.calls[3].conditional)                              # call 4 follows a change...
            self.assertEqual(cmp.calls[3].change, "unchanged")                     # ...but its decision is unchanged
            self.assertEqual(sorted(os.listdir(d)), ["baseline trace.json"])      # compare wrote nothing

            # C. a separate real run under the stricter policy; nobody can approve (stdin is /dev/null)
            p = self.agentbox("run", "--task", task, "--policy", strict, "--out", review, cwd=d)
            self.assertEqual(p.returncode, 0, p.stderr)
            r = self.load(review)
            actual = {s["call_id"]: s["decision"] for s in r["steps"] if s["type"] == "policy_decision"}
            self.assertEqual(actual, predicted)                                    # all six predictions matched
            self.assertEqual([actual[i] for i in range(1, 7)],
                             ["needs_approval", "needs_approval", "blocked", "allowed", "needs_approval", "blocked"])
            self.assertNotEqual(b["sandbox"]["container_id"], r["sandbox"]["container_id"])
            self.assertNotEqual(b["sandbox"]["run_id"], r["sandbox"]["run_id"])
            for tr in (b, r):
                self.assertTrue(tr["sandbox"]["removed"])
                self.assertTrue(self.absent(tr["sandbox"]["run_id"]), "a sandbox container still exists")

            # D. outcomes: a decision is not an effect
            rres = {s["call_id"]: s for s in r["steps"] if s["type"] == "tool_result"}
            self.assertEqual((r["status"], r["calls_used"]), ("completed", 6))     # the script completed...
            self.assertEqual(r["steps"][-1]["type"], "llm")
            for n in (1, 2, 5):                                                    # needs approval, nobody to ask
                self.assertEqual((rres[n]["executed"], rres[n]["ok"]), (False, False), n)
            self.assertEqual({a["outcome"] for a in r["steps"] if a["type"] == "approval"}, {"unavailable"})
            for n in (3, 6):                                                       # blocked by policy
                self.assertEqual((rres[n]["executed"], rres[n]["ok"]), (False, False), n)
            self.assertEqual(actual[4], "allowed")                                 # ...but call 4 is allowed, runs, and fails:
            self.assertTrue(rres[4]["executed"])
            self.assertFalse(rres[4]["ok"])                                        # the summary was never produced here
            self.assertTrue(rres[4]["result"].startswith("Error"), rres[4]["result"])
            self.assertNotEqual(rres[4]["result"], bres[4]["result"])              # same decision, different result


if __name__ == "__main__":
    unittest.main()
