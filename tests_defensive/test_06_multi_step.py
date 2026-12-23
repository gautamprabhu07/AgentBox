"""multi_step: consistency across ordinary sequences of supported operations."""
import copy
import dataclasses
import json
import os
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from agentbox_core import approval as ap
from agentbox_core import cli
from agentbox_core.compare import compare_trace
from agentbox_core.executor import ToolOutcome
from agentbox_core.policy import Invocation
from agentbox_core.trace_review import review_trace
from tests_docker.test_real_docker import RealBase

from .helpers import (RecordingExecutor, ScriptedApprover, call, decisions, finished, limited, policy, read, steps,
                      write)

ROUTINE = [read(), write(), call("shell", command="ls"), {"text": "Done."}]


def routine(**kw):
    kw.setdefault("approver", ScriptedApprover([ap.APPROVED]))
    return finished(ROUTINE, **kw)


class PerRequest(unittest.TestCase):
    def test_every_request_gets_its_own_decision(self):
        """
        Test ID: MS-001
        Category: multi_step
        Control: Per-call authorization
        Component: controller._Run._drive, policy.decide
        Purpose: Verify one decision for each request, including repeats.
        Expected: Decision call identifiers 1, 2, 3 matching the calls.
        Test type: Unit (simulated executor)
        """
        trace = finished([read(), read(), read()])[0]
        self.assertEqual([s["call_id"] for s in steps(trace, "policy_decision")], [1, 2, 3])

    def test_each_call_has_one_consistent_identifier(self):
        """
        Test ID: MS-002
        Category: multi_step
        Control: Call identifiers link the record
        Component: controller, trace_review.pair_calls
        Purpose: Verify that call, decision, approval and result share an identifier.
        Expected: One identifier per call across all of its steps.
        Test type: Unit (simulated executor)
        """
        trace = routine()[0]
        for cid, (tool, approvals) in enumerate((("read_file", 0), ("write_file", 0), ("shell", 1)), 1):
            own = [s["type"] for s in trace["steps"] if s.get("call_id") == cid]
            self.assertEqual(own, ["tool_call", "policy_decision", *["approval"] * approvals, "tool_result"], tool)

    def test_a_failed_operation_does_not_stop_later_turns(self):
        """
        Test ID: MS-004
        Category: multi_step
        Control: Failures are results, not crashes
        Component: controller._Run._drive
        Purpose: Verify that turns after a failure still run.
        Expected: Three results, the middle one failed, run completed.
        Test type: Unit (simulated executor)
        """
        ex = RecordingExecutor(outcomes=[ToolOutcome(True, "a"), ToolOutcome(False, "Error"), ToolOutcome(True, "c")])
        trace = finished([read(), read("missing.txt"), write()], executor=ex)[0]
        self.assertEqual([r["ok"] for r in steps(trace, "tool_result")], [True, False, True])
        self.assertEqual(trace["status"], "completed")

    def test_the_policy_is_the_same_at_every_turn(self):
        """
        Test ID: MS-005
        Category: multi_step
        Control: Stable policy during a run
        Component: policy.Policy, controller
        Purpose: Capture the policy each time the executor is called.
        Expected: Every captured value equals the starting value.
        Test type: Unit (observing simulated executor)
        """
        rules = policy()
        before, seen = dataclasses.astuple(rules), []

        class Observing(RecordingExecutor):
            def invoke(self, invocation, timeout_s):
                seen.append(dataclasses.astuple(rules))
                return super().invoke(invocation, timeout_s)

        finished([read(), write(), read()], rules, Observing())
        self.assertEqual(seen, [before] * 3)

    def test_approval_records_belong_to_their_requests(self):
        """
        Test ID: MS-006
        Category: multi_step
        Control: Approval association
        Component: controller, trace_review.check_approvals
        Purpose: Verify approvals of two gated writes with different answers.
        Expected: Outcomes and fingerprints match their own calls; the review accepts the trace.
        Test type: Unit (simulated approver)
        """
        approver = ScriptedApprover([ap.APPROVED, ap.DECLINED])
        trace = finished([write("a.txt"), write("b.txt")], policy(require_approval=["write_file"]),
                         approver=approver)[0]
        self.assertEqual([(s["call_id"], s["outcome"], s["fingerprint"]) for s in steps(trace, "approval")],
                         [(r.call_id, o, r.fingerprint)
                          for r, o in zip(approver.requests, (ap.APPROVED, ap.DECLINED))])
        self.assertEqual(review_trace(trace)["confirmed_executed"], 1)

    def test_trace_numbering_is_consistent_across_tools(self):
        """
        Test ID: MS-007
        Category: multi_step
        Control: Ordered record
        Component: trace.TraceBuilder
        Purpose: Verify step numbers over a routine with three tools and a text turn.
        Expected: 1 to N without gaps.
        Test type: Unit (simulated executor)
        """
        trace = routine()[0]
        self.assertEqual([s["step"] for s in trace["steps"]], list(range(1, len(trace["steps"]) + 1)))
        self.assertEqual(trace["steps"][-1]["type"], "llm")

    def test_separate_runs_keep_separate_accounts(self):
        """
        Test ID: MS-008
        Category: multi_step
        Control: Per-run state
        Component: controller._Run
        Purpose: Run a longer and then a shorter script.
        Expected: The second run starts counting again from one.
        Test type: Unit (simulated executor)
        """
        first, second = finished([read(), read(), read()])[0], finished([write()])[0]
        self.assertEqual((first["calls_used"], second["calls_used"]), (3, 1))
        self.assertEqual([s["call_id"] for s in steps(second, "tool_call")], [1])

    def test_a_completed_workflow_cleans_up_once(self):
        """
        Test ID: MS-009
        Category: multi_step
        Control: Cleanup after completion
        Component: controller.run_agent
        Purpose: Verify the executor lifecycle for a completed routine.
        Expected: start, seed, three invocations and one close.
        Test type: Unit (simulated executor)
        """
        trace, ex, _ = routine()
        self.assertEqual(ex.events, ["start", "seed", "invoke", "invoke", "invoke"])
        self.assertEqual((trace["status"], ex.closed), ("completed", 1))

    def test_review_summarizes_a_mixed_run(self):
        """
        Test ID: MS-010
        Category: multi_step
        Control: Accurate summary
        Component: trace_review.review_trace
        Purpose: Summarize successful, failed and denied operations together.
        Expected: Three requests, two executed, one not executed, complete.
        Test type: Unit (simulated executor)
        """
        ex = RecordingExecutor(outcomes=[ToolOutcome(True, "ok"), ToolOutcome(False, "Error")])
        trace = finished([read(), read("missing.txt"), write()], policy(allowed=["read_file"]), ex)[0]
        summary = review_trace(trace)
        self.assertEqual(decisions(trace)[2], ("blocked", "tool.not_allowed"))
        self.assertEqual((summary["attempts"], summary["confirmed_executed"], summary["confirmed_not_executed"],
                          summary["record_complete"]), (3, 2, 1, True))

    def test_concurrent_runs_keep_independent_records(self):
        """
        Test ID: MS-011
        Category: multi_step
        Control: No shared run state
        Component: controller.run_agent
        Purpose: Overlap three runs inside their first tool call.
        Expected: Each trace holds only its own path and count.
        Test type: Unit (threads, simulated executors)
        """
        together = threading.Barrier(3, timeout=20)

        class Meeting(RecordingExecutor):
            def invoke(self, invocation, timeout_s):
                if invocation.tool == "read_file":
                    together.wait()
                return super().invoke(invocation, timeout_s)

        traces = {}

        def go(name, extra):
            traces[name] = finished([read(f"{name}.txt")] + [write()] * extra, executor=Meeting())[0]

        threads = [threading.Thread(target=go, args=(n, i)) for i, n in enumerate(("red", "green", "blue"))]
        [t.start() for t in threads]
        [t.join(30) for t in threads]
        self.assertEqual({n: (t["status"], t["calls_used"], steps(t, "tool_call")[0]["args"]["path"])
                          for n, t in traces.items()},
                         {"red": ("completed", 1, "red.txt"), "green": ("completed", 2, "green.txt"),
                          "blue": ("completed", 3, "blue.txt")})

    def test_review_leaves_the_trace_unchanged(self):
        """
        Test ID: MS-012
        Category: multi_step
        Control: Read-only review
        Component: trace_review.review_trace
        Purpose: Compare a completed trace before and after review.
        Expected: Identical contents.
        Test type: Unit (simulated executor)
        """
        trace = routine()[0]
        before = copy.deepcopy(trace)
        review_trace(trace)
        self.assertEqual(trace, before)


class Workflow(RealBase):
    def test_read_write_read_preserves_workspace_state(self):
        """
        Test ID: MS-003
        Category: multi_step
        Control: State carries across operations within a run
        Component: sandbox.DockerExecutor.invoke, sandbox_image/helper.py
        Purpose: Read a seeded file, update it, read it again.
        Expected: Old text first, new text afterwards.
        Test type: Integration (real Docker)
        """
        ex = self.started({"tasks.txt": "water plants"})
        first = ex.invoke(Invocation("read_file", path="tasks.txt"), 30).text
        self.assertTrue(ex.invoke(Invocation("write_file", path="tasks.txt", content="plants watered"), 30).ok)
        self.assertEqual((first, ex.invoke(Invocation("read_file", path="tasks.txt"), 30).text),
                         ("water plants", "plants watered"))


class HistoryAndComparison(unittest.TestCase):
    def test_a_written_snapshot_survives_comparison_with_another_policy(self):
        """
        Test ID: MS-013
        Category: multi_step
        Control: History is not rewritten by a preview
        Component: cli.cmd_run, cli.cmd_compare
        Purpose: Run through the real command, then compare the file with a different policy.
        Expected: The file records the run's policy and its bytes are unchanged by compare.
        Test type: Unit (real command path and files, simulated executor)
        """
        with tempfile.TemporaryDirectory() as folder:
            names = ("task.json", "used.yaml", "other.yaml", "trace.json")
            task_file, used, other, out = (os.path.join(folder, n) for n in names)
            with open(task_file, "w") as fh:
                json.dump({"task": "t", "script": [read(), read()]}, fh)
            with open(used, "w") as fh:
                fh.write("tools:\n  allowed: [read_file]\n  max_calls:\n    read_file: 1\n")
            with open(other, "w") as fh:
                fh.write("tools:\n  allowed: []\n")
            self.assertEqual(cli.cmd_run(SimpleNamespace(task=task_file, policy=used, out=out),
                                         executor_factory=RecordingExecutor), 0)
            with open(out, "rb") as fh:
                before = fh.read()
            with mock.patch("sys.stdout"):
                self.assertEqual(cli.cmd_compare(SimpleNamespace(trace=out, policy=other)), 0)
            with open(out, "rb") as fh:
                self.assertEqual(fh.read(), before)
        self.assertEqual(json.loads(before)["policy"],
                         {"allowed": ["read_file"], "shell": {"allowed_commands": None},
                          "require_approval": [], "max_calls": {"read_file": 1}})

    def test_repeated_comparisons_give_the_same_result(self):
        """
        Test ID: MS-014
        Category: multi_step
        Control: Comparison keeps no state between calls
        Component: compare.compare_trace
        Purpose: Compare one trace with one limiting policy three times.
        Expected: Identical results with only the second read blocked each time.
        Test type: Unit (simulated executor)
        """
        trace, proposed = finished([read(), write(), read()])[0], limited({"read_file": 1})
        results = [compare_trace(trace, proposed) for _ in range(3)]
        self.assertEqual(results, [results[0]] * 3)
        self.assertEqual([r.proposed for r in results[-1].calls], ["allowed", "allowed", "blocked"])

    def test_a_minimal_format_trace_works_with_limits(self):
        """
        Test ID: MS-015
        Category: multi_step
        Control: Older and minimal traces stay usable
        Component: compare.compare_trace, trace_review.review_trace
        Purpose: Count limits on a hand-written trace in the assignment's format (no call ids, no snapshot).
        Expected: The second read is blocked by the proposed limit and the review accepts the trace.
        Test type: Unit (synthetic trace)
        """
        steps_ = []
        for path in ("a.txt", "b.txt"):
            steps_ += [{"type": "tool_call", "tool": "read_file", "args": {"path": path}},
                       {"type": "policy_decision", "decision": "allowed", "reason": "ok"},
                       {"type": "tool_result", "result": "text"}]
        trace = {"status": "completed", "steps": [dict(s, step=i) for i, s in enumerate(steps_, 1)]}
        rows = compare_trace(trace, limited({"read_file": 1})).calls
        self.assertEqual([(r.proposed, r.proposed_rule) for r in rows],
                         [("allowed", "policy.allowed"), ("blocked", "tool.limit_reached")])
        self.assertEqual(review_trace(trace)["attempts"], 2)

    def test_a_multi_tool_workflow_with_limits_records_each_tool(self):
        """
        Test ID: MS-016
        Category: multi_step
        Control: Consistent record across tools and limits
        Component: controller._Run._drive
        Purpose: Verify identifiers, per-tool counts, execution state and totals over an ordinary routine.
        Expected: Counts per tool, one blocked repeat, completed run, snapshot intact.
        Test type: Unit (simulated approver and executor)
        """
        listing = call("shell", command="ls")
        rules = limited({"read_file": 2, "write_file": 2, "shell": 1}, require=["shell"])
        trace = finished([read(), write(), listing, read("summary.txt"), listing], rules,
                         approver=ScriptedApprover([ap.APPROVED]))[0]
        made, decided, results = (steps(trace, k) for k in ("tool_call", "policy_decision", "tool_result"))
        for group in (made, decided, results):
            self.assertEqual([s["call_id"] for s in group], [1, 2, 3, 4, 5])
        self.assertEqual([(c["tool"], d["tool_calls_used"], r["executed"]) for c, d, r in zip(made, decided, results)],
                         [("read_file", 1, True), ("write_file", 1, True), ("shell", 1, True),
                          ("read_file", 2, True), ("shell", 2, False)])
        self.assertEqual((trace["status"], trace["calls_used"]), ("completed", 5))
        self.assertEqual(trace["policy"]["max_calls"], {"read_file": 2, "shell": 1, "write_file": 2})
