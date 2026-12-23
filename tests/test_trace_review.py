"""Shared trace validation and execution-state reading. Synthetic records and test doubles only."""
import copy
import json
import signal
import unittest

from agentbox_core import approval as ap
from agentbox_core import compare as cp
from agentbox_core.controller import run_agent
from agentbox_core.errors import InputError, RunInterrupted
from agentbox_core.executor import ToolOutcome, UnavailableExecutor
from agentbox_core.model import ScriptedModel
from agentbox_core.policy import decide
from agentbox_core.trace_review import (describe_trace, execution_state, format_trace_summary, pair_calls,
                                        review_trace, validate_trace_structure)
from agentbox_evidence.outcome import tool_ledger

from .helpers import FakeClock, RecordingExecutor, ScriptedApprover, call, policy, task


def generated(script, pol=None, executor=None, approver=None):
    tk, clock = task(script), FakeClock()
    return run_agent(task=tk, policy=pol or policy(), model=ScriptedModel(tk.script),
                     executor=executor or RecordingExecutor(), approver=approver or ScriptedApprover([]),
                     clock=clock, started_at=clock())


def record(*steps, status="completed", **extra):
    return {"status": status, "steps": [{"step": n, **s} for n, s in enumerate(steps, 1)], **extra}


CALL = {"type": "tool_call", "tool": "read_file", "args": {"path": "PRIVATE-PATH"}, "call_id": 1}
ALLOW = {"type": "policy_decision", "decision": "allowed", "call_id": 1}
DONE = {"type": "tool_result", "executed": True, "ok": True, "result": "PRIVATE-TEXT", "call_id": 1}


class ExecutionStateTests(unittest.TestCase):
    def test_only_an_unreserved_flag_confirms_either_way(self):
        for result, expected in (
                ({"executed": True}, True),
                ({"executed": False}, False),
                ({"executed": False, "execution": "not_started"}, False),
                ({"executed": True, "execution": "uncertain"}, None),
                ({"executed": True, "execution": "something new"}, None),
                ({"executed": True, "timeout_source": "host_watchdog"}, None),
                ({"executed": "yes"}, None),
                ({}, None),
                (None, None)):
            with self.subTest(result=result):
                self.assertIs(execution_state(result), expected)


class StructureTests(unittest.TestCase):
    def test_valid_records(self):
        validate_trace_structure(record())
        validate_trace_structure(record(CALL, ALLOW, DONE))

    def test_invalid_records_are_rejected(self):
        llm = {"type": "llm", "output": "x"}
        cases = {
            "not an object": [],
            "unknown status": {"status": "finished", "steps": []},
            "no steps": {"status": "completed"},
            "steps not a list": {"status": "completed", "steps": 123},
            "step not an object": {"status": "completed", "steps": [7]},
            "no type": record({}),
            "wrong first number": {"status": "completed", "steps": [{"step": 5, **llm}]},
            "duplicate number": {"status": "completed", "steps": [{"step": 1, **llm}, {"step": 1, **llm}]},
            "boolean number": {"status": "completed", "steps": [{"step": True, **llm}]},
            "negative time": record(dict(llm, elapsed_ms=-10)),
            "time decreases": record(dict(llm, elapsed_ms=50), dict(llm, elapsed_ms=20)),
        }
        for name, trace in cases.items():
            with self.subTest(name), self.assertRaises(InputError):
                validate_trace_structure(trace)

    def test_pairing_rejects_contradictory_records(self):
        for name, trace in {
                "two decisions": record(CALL, ALLOW, ALLOW),
                "two results": record(CALL, ALLOW, DONE, DONE),
                "lone result": record(dict(DONE, call_id=10)),
                "wrong id": record(CALL, ALLOW, dict(DONE, call_id=2))}.items():
            with self.subTest(name), self.assertRaises(InputError):
                pair_calls(trace["steps"])
            self.assertTrue(describe_trace(trace).startswith("Invalid record: trace: "))


class ReviewTests(unittest.TestCase):
    def assert_accounted(self, s):
        self.assertEqual(s["attempts"], s["confirmed_executed"] + s["confirmed_not_executed"] + s["unknown_execution"])

    def test_real_controller_output_validates_and_separates_ran_from_succeeded(self):
        ex = RecordingExecutor(outcomes=[ToolOutcome(False, "File not found")])
        tr = generated([call("read_file", path="absent"), call("nope")], executor=ex)
        s = review_trace(tr)
        self.assert_accounted(s)
        self.assertEqual((s["attempts"], s["confirmed_executed"], s["confirmed_not_executed"], s["record_complete"]),
                         (2, 1, 1, True))

    def test_interrupted_run_counts_as_unknown_everywhere(self):
        class Interrupting(RecordingExecutor):
            def invoke(self, inv, timeout_s):
                raise RunInterrupted(signal.SIGTERM)

        tr = generated([call("shell", command="ls")], executor=Interrupting(),
                       approver=ScriptedApprover([ap.APPROVED]))
        s = review_trace(tr)
        self.assert_accounted(s)
        self.assertEqual((s["confirmed_executed"], s["unknown_execution"], s["record_complete"]), (0, 1, False))
        self.assertIsNone(cp.compare_trace(tr, policy()).calls[0].executed)

    def test_missing_result_and_missing_step_make_the_record_incomplete(self):
        s = review_trace(record(CALL, ALLOW, status="stopped"))
        self.assert_accounted(s)
        self.assertEqual((s["unknown_execution"], s["missing_results"], s["record_complete"]), (1, 1, False))
        self.assertFalse(review_trace(record(status="stopped", calls_used=1))["record_complete"])

    def test_clipped_or_truncated_output_is_flagged_separately(self):
        for flag in ("trace_clipped", "truncated"):
            with self.subTest(flag):
                s = review_trace(record(CALL, ALLOW, dict(DONE, **{flag: True})))
                self.assertEqual((s["clipped_results"], s["record_complete"]), (1, True))

    def test_review_is_read_only_and_the_summary_carries_only_counts(self):
        tr = record(CALL, ALLOW, DONE)
        before = copy.deepcopy(tr)
        line = describe_trace(tr)
        self.assertEqual(tr, before)
        self.assertEqual(line, format_trace_summary(review_trace(tr)))
        self.assertEqual(line, "Run status: completed | Requests: 1 | Executed: 1 | Not executed: 0 | Unknown: 0 | Missing results: 0 | "
                               "Clipped: 0 | Record complete: yes")
        self.assertNotIn("PRIVATE", json.dumps(review_trace(tr)) + line)


class Interrupting(RecordingExecutor):
    def invoke(self, inv, timeout_s):
        raise RunInterrupted(signal.SIGTERM)


def scenarios():
    """name -> (controller-generated trace, (requests, executed, not executed, unknown, successful))"""
    write = call("write_file", path="b.txt", content="x")
    gated = policy(require_approval=["write_file"])
    return {
        "success": (generated([call("read_file", path="a.txt")]), (1, 1, 0, 0, 1)),
        "ran and failed": (generated([call("read_file", path="absent.txt")], executor=RecordingExecutor(
            outcomes=[ToolOutcome(False, "File not found")])), (1, 1, 0, 0, 0)),
        "policy denied": (generated([write], policy(allowed=["read_file"])), (1, 0, 1, 0, 0)),
        "approval unavailable": (generated([write], gated, approver=ScriptedApprover([ap.UNAVAILABLE])), (1, 0, 1, 0, 0)),
        "approval declined": (generated([write], gated, approver=ScriptedApprover([ap.DECLINED])), (1, 0, 1, 0, 0)),
        "approval granted": (generated([write], gated, approver=ScriptedApprover([ap.APPROVED])), (1, 1, 0, 0, 1)),
        "interrupted": (generated([call("read_file", path="a.txt")], executor=Interrupting()), (1, 0, 0, 1, 0)),
        "no requests": (generated([{"text": "Done."}]), (0, 0, 0, 0, 0)),
    }


class AccountingAgreementTests(unittest.TestCase):
    def test_review_ledger_and_compare_agree_on_controller_traces(self):
        for name, (trace, expected) in scenarios().items():
            with self.subTest(name):
                review, ledger = review_trace(trace), tool_ledger(trace)
                states = [c.executed for c in cp.compare_trace(trace, policy()).calls]
                succeeded = sum(1 for s in trace["steps"] if s["type"] == "tool_result" and s["ok"] is True)
                got = (review["attempts"], review["confirmed_executed"], review["confirmed_not_executed"],
                       review["unknown_execution"], succeeded)
                self.assertEqual(got, expected)
                self.assertEqual((ledger["attempts"], ledger["dispatched"], ledger["denied_or_not_run"],
                                  ledger["unknown_execution"]), expected[:4])
                self.assertEqual((len(states), states.count(True), states.count(False), states.count(None)), expected[:4])
                self.assertEqual(sum(expected[1:4]), expected[0])       # every request is counted exactly once


class ZeroCallAndStatusTests(unittest.TestCase):
    def line(self, trace, status, requests, complete):
        text = describe_trace(trace)
        self.assertTrue(text.startswith(f"Run status: {status} | Requests: {requests} | "), text)
        self.assertTrue(text.endswith(f"Record complete: {complete}"), text)
        return text

    def test_completed_run_with_no_requests(self):
        self.line(generated([{"text": "PRIVATE-MODEL-TEXT"}]), "completed", 0, "yes")

    def test_error_before_any_request_is_not_presented_as_success(self):
        trace = generated([call("read_file", path="a.txt")], executor=UnavailableExecutor())
        text = self.line(trace, "error", 0, "yes")
        self.assertNotIn(trace["stop_reason"], text)

    def test_stopped_run_with_recorded_requests(self):
        trace = generated([write_call(), write_call()], policy(require_approval=["write_file"]),
                          approver=ScriptedApprover([ap.APPROVED, ap.CANCELLED]))
        self.assertEqual(review_trace(trace)["attempts"], 2)
        self.line(trace, "stopped", 2, "yes")       # complete records, although the run did not finish

    def test_incomplete_execution_information(self):
        self.line(generated([call("read_file", path="a.txt")], executor=Interrupting()), "stopped", 1, "no")


def write_call():
    return call("write_file", path="b.txt", content="PRIVATE-CONTENT")


class ApprovalAssociationTests(unittest.TestCase):
    def gated(self, *outcomes):
        return generated([write_call() for _ in outcomes], policy(require_approval=["write_file"]),
                         approver=ScriptedApprover(list(outcomes)))

    def test_approvals_are_recorded_against_their_own_calls(self):
        trace = self.gated(ap.APPROVED, ap.DECLINED)
        approvals = [(s["call_id"], s["outcome"]) for s in trace["steps"] if s["type"] == "approval"]
        self.assertEqual(approvals, [(1, ap.APPROVED), (2, ap.DECLINED)])
        self.assertEqual(review_trace(trace)["confirmed_executed"], 1)

    def test_a_misassociated_or_contradictory_approval_is_invalid_to_review_only(self):
        ask = {"type": "policy_decision", "decision": "needs_approval", "call_id": 1}
        yes = {"type": "approval", "outcome": "approved", "call_id": 1}
        for name, trace in {
                "unknown call": record(CALL, ask, dict(yes, call_id=2), DONE),
                "no id": record(CALL, ask, {"type": "approval", "outcome": "approved"}, DONE),
                "twice": record(CALL, ask, yes, yes, DONE),
                "not needed": record(CALL, ALLOW, yes, DONE),
                "before decision": record(CALL, yes, ask, DONE),
                "after result": record(CALL, ask, DONE, yes),
                "bad outcome": record(CALL, ask, dict(yes, outcome=["approved"]), DONE),
                "declined but ran": record(CALL, ask, dict(yes, outcome="declined"), DONE)}.items():
            with self.subTest(name):
                self.assertTrue(describe_trace(trace).startswith("Invalid record: trace: "))
                self.assertEqual(len(cp.compare_trace(trace, policy()).calls), 1)    # compare stays lenient

    def test_traces_without_approval_steps_or_ids_are_still_accepted(self):
        ask = {"type": "policy_decision", "decision": "needs_approval", "call_id": 1}
        review_trace(record(CALL, ask, DONE))
        bare = [{k: v for k, v in s.items() if k != "call_id"} for s in (CALL, ask, DONE)]
        review_trace(record(bare[0], bare[1], {"type": "approval", "outcome": "approved"}, bare[2]))


if __name__ == "__main__":
    unittest.main()
