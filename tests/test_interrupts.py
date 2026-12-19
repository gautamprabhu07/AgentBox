"""Simulated cancellation, approval bookkeeping and the aggregate result cap (no Docker, no terminal)."""
import json
import os
import signal
import unittest

from agentbox_core import approval as ap
from agentbox_core import controller as c
from agentbox_core.controller import run_agent
from agentbox_core.errors import RunInterrupted
from agentbox_core.executor import ToolOutcome
from agentbox_core.interrupts import InterruptGuard
from agentbox_core.model import ScriptedModel

from .helpers import FakeClock, RecordingExecutor, ScriptedApprover, call, policy, run, task, types

GATED = dict(require_approval=["shell"], commands=["ls", "python3"])


def sh(cmd):
    return call("shell", command=cmd)


def go(script, executor=None, approver=None, model=None, guard=None, pol=None, clock=None):
    clock = clock or FakeClock()
    ex = executor or RecordingExecutor(clock)
    tk = task(script)
    tr = run_agent(task=tk, policy=pol or policy(**GATED), model=model or ScriptedModel(tk.script), executor=ex,
                   approver=approver or ScriptedApprover([]), clock=clock, started_at=clock(), guard=guard)
    return tr, ex


class InterruptingExecutor(RecordingExecutor):
    def __init__(self, state="uncertain", **kw):
        super().__init__(**kw)
        self.dispatch_state = state

    def invoke(self, invocation, timeout_s):
        self.calls.append(invocation)
        raise RunInterrupted(signal.SIGTERM)


class StopsAtStartup(RecordingExecutor):
    def start(self, run_id, timeout_s):
        raise RunInterrupted(signal.SIGINT)


class InterruptSimulation(unittest.TestCase):
    def test_in_flight_command_is_marked_uncertain_never_not_executed(self):
        tr, ex = go([sh("ls"), sh("ls")], executor=InterruptingExecutor("uncertain"), approver=ScriptedApprover([ap.APPROVED]))
        res = [s for s in tr["steps"] if s["type"] == "tool_result"][0]
        self.assertEqual((tr["status"], res["executed"], res["execution"], res["interrupted"]), ("stopped", True, "uncertain", True))
        self.assertIn("may or may not have run", res["result"])
        self.assertEqual(len(ex.calls), 1)  # nothing after it was dispatched
        self.assertEqual(ex.closed, 1)
        self.assertEqual(tr["interrupt"]["by"], "SIGTERM")
        self.assertIn("SIGTERM", tr["stop_reason"])

    def test_interrupt_before_dispatch_started_says_not_started(self):
        tr, ex = go([sh("ls")], executor=InterruptingExecutor("not_started"), approver=ScriptedApprover([ap.APPROVED]))
        res = [s for s in tr["steps"] if s["type"] == "tool_result"][0]
        self.assertEqual((res["executed"], res["execution"]), (False, "not_started"))

    def test_interrupt_during_startup_still_cleans_up_and_writes_a_valid_trace(self):
        tr, ex = go([sh("ls")], executor=StopsAtStartup())
        self.assertEqual((tr["status"], ex.closed, tr["calls_used"]), ("stopped", 1, 0))
        self.assertEqual(types(tr), ["stop"])
        json.dumps(tr, allow_nan=False)

    def test_interrupt_while_waiting_for_approval_is_cancellation_not_denial(self):
        tr, ex = go([sh("ls"), sh("ls")], approver=ScriptedApprover([RunInterrupted(signal.SIGINT)]))
        self.assertEqual(tr["status"], "stopped")
        self.assertEqual(ex.calls, [])
        self.assertEqual(ex.closed, 1)
        appr = [s for s in tr["steps"] if s["type"] == "approval"]
        self.assertEqual([a["outcome"] for a in appr], ["cancelled"])
        self.assertEqual(types(tr).count("tool_call"), 1)  # no later turn
        res = [s for s in tr["steps"] if s["type"] == "tool_result"][0]
        self.assertEqual((res["executed"], res["execution"]), (False, "not_started"))

    def test_operator_abort_answer_stops_the_whole_run_but_denial_does_not(self):
        tr, ex = go([sh("ls"), sh("ls"), sh("ls")], approver=ScriptedApprover([ap.DECLINED, ap.CANCELLED, ap.APPROVED]))
        self.assertEqual(tr["status"], "stopped")
        self.assertEqual(types(tr).count("tool_call"), 2)
        self.assertEqual(ex.calls, [])

    def test_cleanup_failure_keeps_the_original_interruption_reason(self):
        ex = InterruptingExecutor("uncertain", raise_on_close=OSError("rm failed at /secret/path"))
        tr, _ = go([sh("ls")], executor=ex, approver=ScriptedApprover([ap.APPROVED]))
        self.assertEqual(tr["status"], "error")
        self.assertIn("cleanup failed", tr["stop_reason"])
        self.assertIn("interrupted by SIGTERM", tr["stop_reason"])
        self.assertEqual(tr["interrupt"]["by"], "SIGTERM")
        self.assertNotIn("/secret", json.dumps(tr))
        self.assertEqual([s["stage"] for s in tr["steps"] if s["type"] == "error"], ["cleanup"])

    def test_repeated_signals_never_tear_cleanup_and_are_counted(self):
        guard = InterruptGuard().install()
        self.addCleanup(guard.restore)
        order = []

        class Ex(RecordingExecutor):
            def close(self):
                order.append("close-start")
                os.kill(os.getpid(), signal.SIGTERM)  # second and third stop requests while cleaning up
                os.kill(os.getpid(), signal.SIGINT)
                order.append("close-end")
                super().close()

        class Model:
            def __init__(self):
                self.n = 0

            def next_turn(self, ctx):
                os.kill(os.getpid(), signal.SIGINT)  # the first stop request, mid-run
                return None

        tr, ex = go([], executor=Ex(), model=Model(), guard=guard)
        self.assertEqual(order, ["close-start", "close-end"])
        self.assertEqual((tr["status"], ex.closed, guard.count), ("stopped", 1, 3))
        self.assertEqual((tr["interrupt"]["by"], tr["interrupt"]["stop_requests"]), ("SIGINT", 3))

    def test_signal_arriving_during_cleanup_is_deferred_not_raised(self):
        guard = InterruptGuard().install()
        self.addCleanup(guard.restore)
        with guard.critical():
            os.kill(os.getpid(), signal.SIGTERM)  # must not raise here
        self.assertEqual((guard.count, guard.signal_name), (1, "SIGTERM"))
        with self.assertRaises(RunInterrupted):  # outside cleanup the first request is delivered once
            os.kill(os.getpid(), signal.SIGINT)
            for _ in range(1000):
                pass
        os.kill(os.getpid(), signal.SIGINT)  # later requests only count
        self.assertEqual(guard.count, 3)

    def test_exit_codes(self):
        g = InterruptGuard()
        self.assertEqual(g.exit_code(), 130)
        g.first = signal.SIGTERM
        self.assertEqual(g.exit_code(), 143)
        g.first = signal.SIGINT
        self.assertEqual(g.exit_code(), 130)

    def test_handlers_are_restored(self):
        before = signal.getsignal(signal.SIGTERM)
        g = InterruptGuard().install()
        self.assertNotEqual(signal.getsignal(signal.SIGTERM), before)
        g.restore()
        self.assertEqual(signal.getsignal(signal.SIGTERM), before)


class ApprovalBookkeeping(unittest.TestCase):
    class Slow:
        last_detail = "stdin is not a terminal"

        def __init__(self, clock, cost, outcome):
            self.clock, self.cost, self.outcome = clock, cost, outcome

        def request(self, req):
            self.clock.advance(self.cost)
            return self.outcome

    def test_wait_time_and_detail_are_recorded_and_slots_are_not_double_counted(self):
        clock = FakeClock()
        tr, ex = go([sh("ls"), sh("ls")], approver=self.Slow(clock, 2.5, ap.UNAVAILABLE), clock=clock)
        appr = [s for s in tr["steps"] if s["type"] == "approval"]
        self.assertEqual([a["approval_wait_ms"] for a in appr], [2500, 2500])
        self.assertEqual(appr[0]["detail"], "stdin is not a terminal")
        self.assertEqual((tr["calls_used"], tr["status"], ex.calls), (2, "completed", []))
        self.assertEqual([s["call_id"] for s in tr["steps"] if s["type"] == "tool_result"], [1, 2])

    def test_unreviewable_requests_are_not_executed_and_run_continues(self):
        tr, ex = go([sh("ls"), call("read_file", path="a")], approver=ScriptedApprover([ap.UNREVIEWABLE]))
        res = [s for s in tr["steps"] if s["type"] == "tool_result"]
        self.assertEqual([(r["executed"]) for r in res], [False, True])
        self.assertIn("too large to review", res[0]["result"])

    def test_keystrokes_never_reach_the_trace(self):
        class Typed:
            last_detail = "invalid response"

            def request(self, req):
                self._typed = "yes SECRETCODE"  # whatever the human typed stays inside the approver
                return ap.DECLINED
        tr, _ = go([sh("ls")], approver=Typed())
        self.assertNotIn("SECRETCODE", json.dumps(tr))

    def test_late_yes_loses_to_the_deadline(self):
        clock = FakeClock()
        tr, ex = go([sh("ls"), sh("ls")], approver=self.Slow(clock, 200, ap.APPROVED), clock=clock,
                    pol=policy(max_seconds=120, **GATED))
        self.assertEqual((tr["status"], ex.calls), ("budget_exceeded", []))
        self.assertEqual([s["outcome"] for s in tr["steps"] if s["type"] == "approval"], ["expired"])


class AggregateResultCap(unittest.TestCase):
    def results(self, tr):
        return [s for s in tr["steps"] if s["type"] == "tool_result"]

    def retained(self, tr):
        return sum(len(r["result"].encode("utf-8")) for r in self.results(tr))

    def test_cumulative_cap_holds_across_the_boundary_and_many_later_turns(self):
        big = "é" * 400_000  # 800,000 UTF-8 bytes per result: bytes, not characters, are what is capped
        n = 130
        ex = RecordingExecutor(outcomes=[ToolOutcome(True, big) for _ in range(n)])
        tr, _, _ = run([call("read_file", path="a")] * n, executor=ex, pol=policy(max_tool_calls=n))
        res = self.results(tr)
        self.assertEqual(len(res), n)                                   # every step kept
        self.assertEqual([s["step"] for s in tr["steps"]], list(range(1, len(tr["steps"]) + 1)))
        self.assertLessEqual(self.retained(tr), c.TRACE_RESULT_BUDGET)  # a true hard cap
        whole = [r for r in res if not r.get("trace_clipped")]
        self.assertEqual(len(whole), c.TRACE_RESULT_BUDGET // len(big.encode()))
        self.assertTrue(all(r["result"] == big for r in whole))         # results before the limit are complete
        clipped = [r for r in res if r.get("trace_clipped")]
        self.assertEqual(len(clipped), n - len(whole))
        for r in clipped:
            self.assertEqual(r["trace_clip_reason"], "aggregate_result_budget")
            self.assertEqual(r["original_bytes"], len(big.encode()))
            self.assertEqual(r["retained_bytes"], len(r["result"].encode()))
            self.assertIsInstance(r["result"], str)
        self.assertEqual(clipped[-1]["result"], "")                    # exhausted allowance: empty string + metadata
        self.assertEqual(clipped[-1]["retained_bytes"], 0)
        self.assertEqual(tr["status"], "completed")

    def test_first_overflowing_result_keeps_a_valid_utf8_prefix_of_the_remainder(self):
        c_budget = c.TRACE_RESULT_BUDGET
        one_mib = "x" * c.MAX_RESULT_CHARS  # the per-result limit; seven of them, then one that leaves 3 bytes
        outcomes = ([ToolOutcome(True, one_mib)] * 7 + [ToolOutcome(True, "y" * (c_budget - 7 * c.MAX_RESULT_CHARS - 3)),
                    ToolOutcome(True, "€€€"), ToolOutcome(True, "z")])
        tr, _, _ = run([call("read_file", path="a")] * 10, executor=RecordingExecutor(outcomes=outcomes),
                       pol=policy(max_tool_calls=10))
        r = self.results(tr)
        self.assertFalse(any(x.get("trace_clipped") for x in r[:8]))
        self.assertEqual(self.retained(tr) - len(r[8]["result"].encode()) - len(r[9]["result"].encode()), c_budget - 3)
        self.assertEqual((r[8]["result"], r[8]["retained_bytes"], r[8]["original_bytes"]), ("€", 3, 9))  # no split character
        self.assertEqual((r[9]["result"], r[9]["trace_clipped"]), ("", True))
        self.assertLessEqual(self.retained(tr), c_budget)

    def test_short_results_are_never_clipped_before_the_limit(self):
        ex = RecordingExecutor(outcomes=[ToolOutcome(True, f"r{i}") for i in range(30)])
        tr, _, _ = run([call("read_file", path="a")] * 30, executor=ex, pol=policy(max_tool_calls=30))
        self.assertFalse(any(r.get("trace_clipped") for r in self.results(tr)))

    def test_blocked_and_approval_results_count_against_the_same_allowance(self):
        tr, _, _ = run([call("nope")] * 5, pol=policy(max_tool_calls=5))
        self.assertGreater(c_bytes := self.retained(tr), 0)
        self.assertLessEqual(c_bytes, c.TRACE_RESULT_BUDGET)


if __name__ == "__main__":
    unittest.main()
