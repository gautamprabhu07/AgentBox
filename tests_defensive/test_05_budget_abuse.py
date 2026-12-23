"""budget_abuse: call accounting and deadline rules with a fake clock. Nothing sleeps or generates load.

These do not address the historical 5.68 s overrun, whose cause is still unexplained."""
import signal
import threading
import unittest

from agentbox_core import approval as ap
from agentbox_core.errors import RunInterrupted
from agentbox_core.trace_review import review_trace
from agentbox_evidence.outcome import tool_ledger
from agentbox_core.executor import ToolOutcome

from .helpers import FakeClock, RecordingExecutor, ScriptedApprover, finished, limited, policy, read, steps, write


class Interrupting(RecordingExecutor):
    def invoke(self, invocation, timeout_s):
        raise RunInterrupted(signal.SIGTERM)


class CallAccounting(unittest.TestCase):
    def test_a_successful_request_uses_one_call(self):
        """
        Test ID: BA-001
        Category: budget_abuse
        Control: Call counter
        Component: controller._Run._drive
        Purpose: Count one successful request.
        Expected: calls_used is 1.
        Test type: Unit (simulated executor)
        """
        trace = finished([read()])[0]
        self.assertEqual((trace["calls_used"], steps(trace, "tool_result")[0]["ok"]), (1, True))

    def test_an_unsuccessful_request_uses_one_call(self):
        """
        Test ID: BA-002
        Category: budget_abuse
        Control: Failures count
        Component: controller._Run._drive
        Purpose: Count one request whose operation failed.
        Expected: calls_used is 1 and the result is not ok.
        Test type: Unit (simulated executor)
        """
        ex = RecordingExecutor(outcomes=[ToolOutcome(False, "Error: file not found")])
        trace = finished([read("missing.txt")], executor=ex)[0]
        self.assertEqual((trace["calls_used"], steps(trace, "tool_result")[0]["ok"]), (1, False))

    def test_a_denied_request_uses_one_call(self):
        """
        Test ID: BA-003
        Category: budget_abuse
        Control: Blocked requests count
        Component: controller._Run._drive
        Purpose: Count a blocked request against the limit.
        Expected: With a limit of one, a second request is not taken.
        Test type: Unit (simulated executor)
        """
        trace, ex, _ = finished([write(), read()], policy(allowed=["read_file"], max_tool_calls=1))
        self.assertEqual((trace["calls_used"], trace["status"], ex.calls), (1, "budget_exceeded", []))

    def test_text_turns_use_no_calls(self):
        """
        Test ID: BA-004
        Category: budget_abuse
        Control: Only tool requests are counted
        Component: controller._Run._drive
        Purpose: Verify that text turns do not consume the limit.
        Expected: Two text turns and one call fit a limit of one.
        Test type: Unit (simulated executor)
        """
        trace = finished([{"text": "a"}, {"text": "b"}, read()], policy(max_tool_calls=1))[0]
        self.assertEqual((trace["calls_used"], trace["status"]), (1, "completed"))

    def test_the_configured_limit_is_recorded(self):
        """
        Test ID: BA-005
        Category: budget_abuse
        Control: Limits are visible in the trace
        Component: controller.run_agent
        Purpose: Verify that the run records the budget it used.
        Expected: max_tool_calls and max_seconds match the policy.
        Test type: Unit (simulated executor)
        """
        trace = finished([read()], policy(max_tool_calls=7, max_seconds=45))[0]
        self.assertEqual((trace["max_tool_calls"], trace["max_seconds"]), (7, 45.0))

    def test_a_script_inside_its_budget_completes(self):
        """
        Test ID: BA-006
        Category: budget_abuse
        Control: Completion status
        Component: controller._Run._drive
        Purpose: Verify that using exactly the limit with the last turn completes.
        Expected: completed, script exhausted.
        Test type: Unit (simulated executor)
        """
        trace = finished([read(), write()], policy(max_tool_calls=2))[0]
        self.assertEqual((trace["status"], trace["stop_reason"]), ("completed", "script exhausted"))

    def test_request_counts_agree_across_components(self):
        """
        Test ID: BA-010
        Category: budget_abuse
        Control: One account of requests
        Component: controller, trace_review.review_trace, outcome.tool_ledger
        Purpose: Compare the counter, the review and the ledger on one run.
        Expected: All report three requests.
        Test type: Unit (simulated executor)
        """
        trace = finished([read(), write(), read()], policy(allowed=["read_file"]))[0]
        self.assertEqual((trace["calls_used"], review_trace(trace)["attempts"], tool_ledger(trace)["attempts"]),
                         (3, 3, 3))


class Time(unittest.TestCase):
    def test_startup_time_is_included(self):
        """
        Test ID: BA-007
        Category: budget_abuse
        Control: One deadline from run start
        Component: controller._Run
        Purpose: Verify that simulated startup time is part of elapsed time.
        Expected: elapsed_ms includes the 4 seconds and the executor gets less than the full budget.
        Test type: Unit (fake clock, simulated executor)
        """
        clock = FakeClock()
        ex = RecordingExecutor(clock, start_cost=4)
        trace = finished([read()], policy(max_seconds=10), ex, clock=clock)[0]
        self.assertEqual((trace["elapsed_ms"], ex.timeouts), (4000, [6.0]))

    def test_approval_waiting_time_is_included(self):
        """
        Test ID: BA-008
        Category: budget_abuse
        Control: Human waiting time counts
        Component: controller._Run._drive
        Purpose: Verify that simulated waiting at the approval prompt counts.
        Expected: Recorded wait and elapsed time of 3 seconds.
        Test type: Unit (fake clock, simulated approver)
        """
        clock = FakeClock()
        approver = ScriptedApprover([ap.APPROVED], clock, cost=3)
        trace = finished([write()], policy(require_approval=["write_file"]), approver=approver, clock=clock)[0]
        self.assertEqual((steps(trace, "approval")[0]["approval_wait_ms"], trace["elapsed_ms"]), (3000, 3000))

    def test_cleanup_keeps_the_run_status(self):
        """
        Test ID: BA-009
        Category: budget_abuse
        Control: Cleanup does not rewrite the outcome
        Component: controller.run_agent
        Purpose: Verify the status after cleanup of a run that reached its call limit.
        Expected: budget_exceeded and one cleanup call.
        Test type: Unit (simulated executor)
        """
        trace, ex, _ = finished([read(), read()], policy(max_tool_calls=1))
        self.assertEqual((trace["status"], ex.closed), ("budget_exceeded", 1))

    def test_interrupted_execution_stays_uncertain(self):
        """
        Test ID: BA-011
        Category: budget_abuse
        Control: No false certainty after a stop
        Component: controller, trace_review.execution_state
        Purpose: Verify how a call stopped in flight is recorded and counted.
        Expected: execution uncertain; counted as unknown, not executed or unexecuted.
        Test type: Unit (simulated interruption)
        """
        trace = finished([read()], executor=Interrupting())[0]
        summary = review_trace(trace)
        self.assertEqual(steps(trace, "tool_result")[0]["execution"], "uncertain")
        self.assertEqual((summary["confirmed_executed"], summary["confirmed_not_executed"],
                          summary["unknown_execution"]), (0, 0, 1))

    def test_elapsed_times_never_go_backwards(self):
        """
        Test ID: BA-012
        Category: budget_abuse
        Control: Monotonic timing record
        Component: trace.TraceBuilder
        Purpose: Verify recorded times over an ordinary run with advancing time.
        Expected: Non-negative, non-decreasing values ending at the run's total.
        Test type: Unit (fake clock)
        """
        clock = FakeClock()
        ex = RecordingExecutor(clock, invoke_cost=1)
        trace = finished([read(), write(), read()], executor=ex, clock=clock)[0]
        times = [s["elapsed_ms"] for s in trace["steps"]]
        self.assertEqual(times, sorted(times))
        self.assertEqual((times[0], times[-1], trace["elapsed_ms"]), (0, 3000, 3000))


class PerToolAccounting(unittest.TestCase):
    def test_overlapping_runs_count_their_own_requests(self):
        """
        Test ID: BA-014
        Category: budget_abuse
        Control: No shared counters
        Component: controller._Run.tool_requests
        Purpose: Verify counting while three runs are forced to be in flight together.
        Expected: Each run counts 1, 2, 3 and blocks only its own third read.
        Test type: Unit (barrier-synchronised threads, simulated executors)
        """
        rules, together, traces = limited({"read_file": 2}), threading.Barrier(3, timeout=20), []

        class Meeting(RecordingExecutor):
            def invoke(self, invocation, timeout_s):
                together.wait()  # every run reaches each of its two dispatches before any continues
                return super().invoke(invocation, timeout_s)

        def go():
            traces.append(finished([read(), read(), read()], rules, Meeting())[0])

        threads = [threading.Thread(target=go) for _ in range(3)]
        [t.start() for t in threads]
        [t.join(30) for t in threads]
        self.assertEqual([[(s["tool_calls_used"], s["decision"]) for s in steps(t, "policy_decision")]
                          for t in traces], [[(1, "allowed"), (2, "allowed"), (3, "blocked")]] * 3)

    def test_all_accounts_agree_when_requests_fail_or_are_limited(self):
        """
        Test ID: BA-015
        Category: budget_abuse
        Control: One account of requests
        Component: controller, trace_review.review_trace, outcome.tool_ledger
        Purpose: Compare the accounts for an allowed, a failed and a limit-blocked request.
        Expected: Three requests everywhere, two dispatched, one not run.
        Test type: Unit (simulated executor)
        """
        ex = RecordingExecutor(outcomes=[ToolOutcome(True, "ok"), ToolOutcome(False, "Error: file not found")])
        trace = finished([read(), read("missing.txt"), read()], limited({"read_file": 2}), ex)[0]
        review, ledger = review_trace(trace), tool_ledger(trace)
        self.assertEqual((trace["calls_used"], len(steps(trace, "tool_call")), review["attempts"], ledger["attempts"],
                          steps(trace, "policy_decision")[-1]["tool_calls_used"]), (3, 3, 3, 3, 3))
        self.assertEqual((review["confirmed_executed"], ledger["dispatched"], len(ex.calls)), (2, 2, 2))
        self.assertEqual((review["confirmed_not_executed"], ledger["denied_or_not_run"]), (1, 1))
