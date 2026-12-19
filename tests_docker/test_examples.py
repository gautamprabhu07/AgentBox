"""The tracked examples work from the checkout exactly as the README says (real CLI, real Docker)."""
import json
import os
import subprocess
import tempfile
import unittest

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


if __name__ == "__main__":
    unittest.main()
