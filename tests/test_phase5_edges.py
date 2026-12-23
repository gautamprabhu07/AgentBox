"""Phase 5 review items that need no Docker: cleanup bound, code reuse, public contract, runtime hygiene."""
import json
import os
import re
import time
import unittest
from unittest import mock

from agentbox_core import approval as ap
from agentbox_core import sandbox as sb
from agentbox_core import terminal as t
from agentbox_core.controller import run_agent
from agentbox_core.dockerio import Allowance
from agentbox_core.errors import ExecutorLost, ExecutorTimeout
from agentbox_core.model import ScriptedModel
from agentbox_core.policy import KNOWN_TOOLS, Invocation

from .fakes import FakeDaemon, image_file, _res
from .helpers import FakeClock, ScriptedApprover, call, policy, run, task, types
import tempfile

RUN = "0123456789abcdef0123456789abcdef"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class HangingRemoval(FakeDaemon):
    """`docker rm` that never returns on its own: it only ends when the caller's allowance runs out."""

    def run(self, args, allowance, **kw):
        if args[0] == "rm":
            while allowance.remaining() > 0:
                time.sleep(0.02)
            raise ExecutorTimeout("injected: daemon stalled")
        return super().run(args, allowance, **kw)


class SlowCleanup(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.img = image_file(self._tmp.name)

    def test_one_bounded_teardown_deadline_and_honest_failure(self):
        d = HangingRemoval()
        ex = sb.DockerExecutor(docker=d, image_id_file=self.img, cleanup_seconds=0.4)
        clock = FakeClock()
        tk = task([call("read_file", path="a")])
        t0 = time.monotonic()
        tr = run_agent(task=tk, policy=policy(), model=ScriptedModel(tk.script), executor=ex,
                       approver=ScriptedApprover([]), clock=clock, started_at=clock())
        took = time.monotonic() - t0
        self.assertLess(took, 2.0)                                # bounded: it did not wait for the stalled daemon
        self.assertEqual(tr["status"], "error")                   # and it does not pretend to have cleaned up
        self.assertIn("cleanup failed", tr["stop_reason"])
        self.assertIn("containment not guaranteed", tr["stop_reason"])
        self.assertFalse(tr["sandbox"]["removed"])
        self.assertEqual(len(d.containers), 1)                    # the owned container really is still there
        ex2 = sb.DockerExecutor(docker=FakeDaemon(), image_id_file=self.img)  # a different run is untouched by this
        self.assertEqual(ex2.describe(), None)

    def test_retry_after_a_stalled_removal_still_targets_only_the_owned_full_id(self):
        d = HangingRemoval()
        ex = sb.DockerExecutor(docker=d, image_id_file=self.img, cleanup_seconds=0.2)
        ex.start(RUN, 30)
        d.containers["f" * 64] = {"name": "agentbox-someone-else", "run": "x"}
        with self.assertRaises(ExecutorLost):
            ex.close()
        mine = ex.container_id
        d.__class__ = FakeDaemon  # the daemon recovers
        ex.close()
        self.assertEqual(set(d.containers), {"f" * 64})
        self.assertNotIn(mine, d.containers)

    def test_cleanup_ceiling_is_the_documented_constant(self):
        self.assertEqual(sb.CLEANUP_SECONDS, 10.0)
        self.assertEqual(sb.WATCHDOG_GRACE_S, 1.5)

    def test_grace_is_part_of_one_shared_allowance_and_cannot_dispatch_more_work(self):
        a = Allowance(2.0 + sb.WATCHDOG_GRACE_S)
        self.assertLessEqual(a.remaining(), 2.0 + sb.WATCHDOG_GRACE_S)
        d = FakeDaemon()
        d.run_response = {**FakeDaemon().run_response, "timed_out": True, "exit_code": None, "signal": 9}
        ex = sb.DockerExecutor(docker=d, image_id_file=self.img)
        ex.start(RUN, 30)
        ex.seed({}, 30)
        with self.assertRaises(ExecutorTimeout):
            ex.invoke(Invocation("shell", argv=("ls",)), 5)
        for inv in (Invocation("shell", argv=("ls",)), Invocation("read_file", path="a")):
            with self.assertRaises(ExecutorLost):                 # the grace never buys another dispatch
                ex.invoke(inv, 5)
        self.assertEqual(len(d.run_requests), 1)


class ConfirmationCode(unittest.TestCase):
    def test_a_repeated_random_draw_is_rejected_so_consecutive_prompts_never_share_a_code(self):
        draws = iter("AAAA" + "AAAA" + "BBBB" + "BBBB" + "CCCC")
        approver = t.TerminalApprover()
        with mock.patch.object(t.secrets, "choice", side_effect=lambda alphabet: next(draws)):
            first = approver._fresh_code()
            second = approver._fresh_code()
            third = approver._fresh_code()
        self.assertEqual((first, second, third), ("AAAA", "BBBB", "CCCC"))

    def test_the_code_space_is_small_by_design_and_documented_as_not_authentication(self):
        self.assertEqual(len(t.CODE_ALPHABET) ** t.CODE_LENGTH, 32 ** 4)  # about 1 in a million per guess
        with open(os.path.join(ROOT, "README.md")) as fh:
            readme = fh.read()
        self.assertIn("not authentication", readme)
        self.assertIn("16,384 characters", readme)


class PublicContract(unittest.TestCase):
    def test_tool_names_and_arguments_are_exactly_the_brief(self):
        self.assertEqual(KNOWN_TOOLS, {"read_file": ("path",), "write_file": ("path", "content"), "shell": ("command",)})

    def test_trace_shape_statuses_and_enums(self):
        tr, _, _ = run([call("read_file", path="a"), call("nope"), {"text": "hi"}])
        self.assertEqual({"status", "steps"} - set(tr), set())
        self.assertIn(tr["status"], {"completed", "budget_exceeded", "stopped", "error"})
        for s in tr["steps"]:
            self.assertEqual({"step", "type"} - set(s), set())
            if s["type"] == "tool_call":
                self.assertEqual({"tool", "args"} - set(s), set())
            if s["type"] == "policy_decision":
                self.assertIn(s["decision"], {"allowed", "blocked", "needs_approval"})
                self.assertIn("reason", s)
            if s["type"] == "tool_result":
                self.assertIsInstance(s["result"], str)
            if s["type"] == "llm":
                self.assertIn("output", s)

    def test_interrupted_invocation_never_implies_success(self):
        from .test_interrupts import InterruptingExecutor, go
        tr, _ = go([call("shell", command="ls")], executor=InterruptingExecutor("uncertain"),
                   approver=ScriptedApprover([ap.APPROVED]))
        res = [s for s in tr["steps"] if s["type"] == "tool_result"][0]
        self.assertIs(res["ok"], False)
        self.assertNotIn("exit_code", res)
        self.assertEqual(tr["status"], "stopped")


class RuntimeHygiene(unittest.TestCase):
    NETWORK_OR_INSTALL = ("urllib", "http.client", "import requests", "ftplib", "smtplib", "import socket", "pip install", "apt-get",
                          "curl ", "wget ", "docker pull", "docker build", "--pull=always", "telemetry", "analytics")

    def test_runtime_code_has_no_network_install_or_build_paths(self):
        paths = [os.path.join(ROOT, "agentbox")]
        for d in ("agentbox_core",):
            paths += [os.path.join(ROOT, d, n) for n in os.listdir(os.path.join(ROOT, d)) if n.endswith(".py")]
        for p in paths:
            with open(p) as fh:
                src = fh.read()
            for needle in self.NETWORK_OR_INSTALL:
                self.assertNotIn(needle, src, f"{os.path.basename(p)} contains {needle!r}")
        with open(os.path.join(ROOT, "agentbox_core", "sandbox.py")) as fh:
            self.assertIn('"--pull=never"', fh.read())

    def test_evidence_observers_are_not_part_of_an_ordinary_run(self):
        """`cli.py` and `redteam.py` are the one deliberate integration point (the `redteam` subcommand
        itself, and only it): every other file in agentbox_core is the ordinary run/compare machinery
        and must stay evidence-free, exactly as the launcher does."""
        exempt = {"cli.py", "redteam.py"}
        for n in os.listdir(os.path.join(ROOT, "agentbox_core")):
            if n.endswith(".py") and n not in exempt:
                with open(os.path.join(ROOT, "agentbox_core", n)) as fh:
                    self.assertNotIn("agentbox_evidence", fh.read(), n)
        with open(os.path.join(ROOT, "agentbox")) as fh:
            self.assertNotIn("agentbox_evidence", fh.read())
        with open(os.path.join(ROOT, "agentbox_core", "controller.py")) as fh:
            self.assertNotIn("agentbox_evidence", fh.read())  # the run loop itself, named explicitly

    def test_nothing_in_the_repo_depends_on_the_recruiter_document_being_present(self):
        for base, _, names in os.walk(ROOT):
            if any(x in base for x in (".git", ".claude", "__pycache__", ".agentbox")):
                continue
            for n in names:
                if n.endswith((".py", ".sh")) or n == "agentbox":
                    with open(os.path.join(base, n)) as fh:
                        text = fh.read()
                    if n != "test_phase5_edges.py":
                        self.assertNotIn("agentbox-assignment", text, os.path.join(base, n))


if __name__ == "__main__":
    unittest.main()
