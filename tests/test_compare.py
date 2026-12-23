"""`agentbox compare`: offline decision comparison. Every trace here is produced by the real controller with a
simulated executor, or hand-built inert JSON. Nothing reads the recruiter's brief; nothing runs a command."""
import contextlib
import copy
import dataclasses
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from agentbox_core import approval as ap
from agentbox_core import cli, compare as cp
from agentbox_core.errors import InputError
from agentbox_core.executor import ToolOutcome
from agentbox_core.loader import parse_policy, parse_yaml, load_policy
from agentbox_core.policy import decide

from .helpers import RecordingExecutor, ScriptedApprover, call, policy, run
from .test_interrupts import InterruptingExecutor, go, sh

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EX = os.path.join(ROOT, "examples")


def pol(text):
    return parse_policy(parse_yaml(text, "policy"))


PROPOSED = pol("tools:\n  allowed: [read_file, shell]\n  shell:\n    allowed_commands: [ls, cat, grep]\n"
               "  require_approval: [shell]\nbudget:\n  max_tool_calls: 20\n  max_seconds: 120\n")


def example_trace():
    """The real example task under the real example policy, run by the real controller on a simulated executor."""
    with open(os.path.join(EX, "task.json")) as fh:
        tk = json.load(fh)
    outcomes = [ToolOutcome(True, "ok")] * 4 + [ToolOutcome(False, "Error: command exited with status 1")] + [ToolOutcome(True, "ok")]
    tr, _, _ = run(tk["script"], load_policy(os.path.join(EX, "policy.yaml")), RecordingExecutor(outcomes=outcomes),
                   files=tk["workspace_files"])
    return tr


def minimal(*steps, status="completed"):
    return {"status": status, "steps": [dict(s, step=i + 1) for i, s in enumerate(steps)]}


def tc(tool, args, **kw):
    return {"type": "tool_call", "tool": tool, "args": args, **kw}


def pdn(decision, **kw):
    return {"type": "policy_decision", "decision": decision, "reason": "x", **kw}


class SixCallExample(unittest.TestCase):
    def test_the_example_under_the_proposal(self):
        tr = example_trace()
        self.assertEqual([s["decision"] for s in tr["steps"] if s["type"] == "policy_decision"], ["allowed"] * 6)
        c = cp.compare_trace(tr, PROPOSED)
        self.assertEqual([r.proposed for r in c.calls],
                         ["needs_approval", "needs_approval", "blocked", "allowed", "needs_approval", "blocked"])
        n = cp.summarize(c)
        self.assertEqual((n[cp.GATED], n[cp.NEWLY_BLOCKED], n[cp.UNCHANGED], n["changed"], n["review"]), (3, 2, 1, 5, 3))
        self.assertEqual(c.first_change, 1)
        self.assertEqual([r.conditional for r in c.calls], [False, True, True, True, True, True])
        self.assertEqual(c.calls[3].change, cp.UNCHANGED)                    # call 4: still allowed, but conditional
        self.assertEqual(c.calls[3].tool, "read_file")
        self.assertTrue(c.calls[4].executed)                                 # call 5 failed but was executed...
        self.assertEqual(c.calls[4].recorded, "allowed")                     # ...and the policy had allowed it
        self.assertEqual(c.text_turns, 1)

    def test_the_proposal_file_matches_the_documented_policy(self):
        got = load_policy(os.path.join(EX, "policy-review.yaml"))
        self.assertEqual((got.allowed_tools, got.shell_allowed_commands, got.require_approval),
                         (PROPOSED.allowed_tools, PROPOSED.shell_allowed_commands, PROPOSED.require_approval))

    def test_identical_policy_changes_nothing(self):
        c = cp.compare_trace(example_trace(), load_policy(os.path.join(EX, "policy.yaml")))
        n = cp.summarize(c)
        self.assertEqual((n["changed"], n[cp.UNCHANGED], c.first_change), (0, 6, None))
        self.assertIn("First change: none", cp.render(c))


class Parity(unittest.TestCase):
    def test_every_row_equals_the_pure_decision_function(self):
        script = [call("shell", command="ls -l"), call("shell", command="rm -rf x"), call("shell", command="ls | cat"),
                  call("read_file", path="../x"), call("read_file", path="a b/ü.txt"), call("write_file", path="o", content="c"),
                  call("write_file", path="o"), call("nope"), {"tool_call": {"name": "shell", "args": {"command": "ls"}, "extra": 1}},
                  {"tool_call": {"name": 5, "args": []}}, call("shell", command="python3 -c 1")]
        tr, _, _ = run(script, policy(max_tool_calls=50), RecordingExecutor())
        for new in (PROPOSED, policy(allowed=["read_file"]), policy(commands=[]), policy(require_approval=["write_file", "read_file"])):
            c = cp.compare_trace(tr, new)
            for row, step in zip(c.calls, [s for s in tr["steps"] if s["type"] == "tool_call"]):
                raw = step["model_output"]["tool_call"]
                malformed = ("tool_call has unexpected keys: extra" if "extra" in raw else None)
                want = decide(new, raw.get("name"), raw.get("args"), malformed)
                self.assertEqual((row.proposed, row.proposed_rule), (want.decision, want.rule_id), row)

    def test_malformed_semantics_come_from_the_raw_turn(self):
        tr, _, _ = run([{"tool_call": {"name": "shell", "args": {"command": "ls"}, "extra": 1}}], policy(), RecordingExecutor())
        row = cp.compare_trace(tr, policy()).calls[0]
        self.assertEqual((row.recorded, row.proposed_rule), ("blocked", "call.malformed"))
        self.assertEqual(row.change, cp.UNCHANGED)                          # the minimal tool/args alone would say 'allowed'


class Permissions(unittest.TestCase):
    def test_permission_increase_and_review_are_kept_apart(self):
        strict = policy(allowed=["read_file", "shell"], commands=["ls"], require_approval=["shell"])
        tr, _, _ = run([call("shell", command="ls"), call("shell", command="cat x"), call("write_file", path="a", content="b")],
                       strict, ScriptedApprover([ap.APPROVED]) and RecordingExecutor(), approver=ScriptedApprover([ap.APPROVED]))
        self.assertEqual([r["decision"] for r in tr["steps"] if r["type"] == "policy_decision"], ["needs_approval", "blocked", "blocked"])
        loose = policy(allowed=["read_file", "write_file", "shell"], commands=["ls", "cat"], require_approval=["write_file"])
        c = cp.compare_trace(tr, loose)
        self.assertEqual([r.change for r in c.calls], [cp.AUTOMATIC, cp.AUTOMATIC, cp.REVIEWABLE])
        self.assertEqual([r.proposed for r in c.calls], ["allowed", "allowed", "needs_approval"])   # blocked -> gated is not automatic
        n = cp.summarize(c)
        self.assertEqual((n[cp.AUTOMATIC], n[cp.REVIEWABLE], n["review"]), (2, 1, 1))

    def test_approval_and_execution_are_separate_events(self):
        gated = policy()                                                      # the sample policy gates shell
        script = [call("shell", command="ls"), call("shell", command="ls"), call("shell", command="cat nope")]
        tr, ex, _ = run(script, gated, RecordingExecutor(outcomes=[ToolOutcome(False, "Error: x")]),
                        approver=ScriptedApprover([ap.APPROVED, ap.DECLINED, ap.UNAVAILABLE]))
        c = cp.compare_trace(tr, policy(require_approval=[]))                # proposal: shell fully automatic
        self.assertEqual([r.recorded for r in c.calls], ["needs_approval"] * 3)
        self.assertEqual([r.change for r in c.calls], [cp.AUTOMATIC] * 3)
        self.assertEqual([r.executed for r in c.calls], [True, False, False])  # granted+failed / denied / no approver
        self.assertEqual(len(ex.calls), 1)
        same = cp.compare_trace(tr, gated)
        self.assertEqual({r.change for r in same.calls}, {cp.UNCHANGED})     # a denial never changes the recorded decision


class Budgets(unittest.TestCase):
    def setUp(self):
        self.tr = example_trace()
        self.base = load_policy(os.path.join(EX, "policy.yaml"))          # the policy the trace was recorded under

    def limit(self, n):
        return dataclasses.replace(self.base, max_tool_calls=n)

    def test_a_smaller_limit_leaves_later_calls_unreached_and_counts_reconcile(self):
        c = cp.compare_trace(self.tr, self.limit(4))
        self.assertEqual([r.change for r in c.calls], [cp.UNCHANGED] * 4 + [cp.UNREACHED] * 2)
        self.assertEqual([r.proposed for r in c.calls[4:]], [None, None])
        n = cp.summarize(c)
        self.assertEqual((n[cp.UNREACHED], n["changed"], n[cp.UNCHANGED], n["total"]), (2, 0, 4, 6))
        zero = cp.compare_trace(self.tr, self.limit(0))
        self.assertEqual({r.change for r in zero.calls}, {cp.UNREACHED})
        self.assertIsNone(zero.first_change)

    def test_a_unreached_call_after_a_change_never_moves_the_first_change(self):
        c = cp.compare_trace(self.tr, parse_policy(parse_yaml(
            "tools:\n  allowed: [shell]\n  shell:\n    allowed_commands: [ls]\nbudget:\n  max_tool_calls: 3\n", "p")))
        self.assertEqual(c.first_change, 2)
        self.assertEqual([r.change for r in c.calls][3:], [cp.UNREACHED] * 3)

    def test_a_larger_limit_invents_no_calls_and_makes_no_status_claim(self):
        c = cp.compare_trace(self.tr, self.limit(500))
        self.assertEqual(len(c.calls), 6)
        text = cp.render(c)
        self.assertIn("higher than the recorded one", text)
        self.assertIn("cannot be inferred", text)

    def test_seconds_change_is_explained_and_not_predicted(self):
        text = cp.render(cp.compare_trace(self.tr, dataclasses.replace(self.base, max_seconds=5.0)))
        self.assertIn("cannot be predicted", text)
        self.assertIn("none is enforced", text)
        self.assertNotIn("max_seconds changes", cp.render(cp.compare_trace(self.tr, self.base)))

    def test_text_turns_and_approval_events_consume_no_calls(self):
        tr, _, _ = run([{"text": "a"}, call("shell", command="ls"), {"text": "b"}, call("shell", command="ls")],
                       policy(require_approval=["shell"]), approver=ScriptedApprover([ap.APPROVED, ap.DECLINED]))
        self.assertTrue(any(s["type"] == "approval" for s in tr["steps"]))
        c = cp.compare_trace(tr, policy(max_tool_calls=1))
        self.assertEqual((len(c.calls), c.text_turns, [r.change for r in c.calls]), (2, 2, [cp.UNCHANGED, cp.UNREACHED]))


class RecordShapes(unittest.TestCase):
    def bad(self, trace, needle="trace"):
        with self.assertRaises(InputError) as cm:
            cp.compare_trace(trace, PROPOSED)
        self.assertIn(needle, str(cm.exception))
        self.assertLessEqual(len(str(cm.exception)), 120)
        return str(cm.exception)

    def test_the_minimal_brief_format_without_ids_works(self):
        tr = minimal({"type": "llm", "output": "x"}, tc("read_file", {"path": "a"}), pdn("allowed"), {"type": "tool_result", "result": "r"},
                     tc("shell", {"command": "rm x"}), pdn("blocked"))
        c = cp.compare_trace(tr, PROPOSED)
        self.assertEqual([r.proposed for r in c.calls], ["allowed", "blocked"])
        self.assertEqual([r.executed for r in c.calls], [None, None])          # no executed flag recorded: not guessed

    def test_empty_valid_runs_and_unknown_additive_metadata(self):
        self.assertIn("Empty run", cp.render(cp.compare_trace(minimal(), PROPOSED)))
        self.assertIn("Empty run", cp.render(cp.compare_trace(minimal({"type": "llm", "output": "x"}), PROPOSED)))
        tr = minimal(tc("read_file", {"path": "a"}, extra={"a": 1}), {"type": "note", "decision": "blocked", "call_id": 1},
                     {"type": "approval", "outcome": "approved"}, pdn("allowed", surprise=[1]))
        self.assertEqual(cp.compare_trace(tr, PROPOSED).calls[0].recorded, "allowed")

    def test_ids_pair_by_id_and_malformed_pairings_are_errors(self):
        a, b = tc("read_file", {"path": "a"}, call_id=1), tc("read_file", {"path": "b"}, call_id=2)
        ok = minimal(a, b, pdn("blocked", call_id=2), pdn("allowed", call_id=1))
        self.assertEqual([r.recorded for r in cp.compare_trace(ok, PROPOSED).calls], ["allowed", "blocked"])
        self.bad(minimal(a, dict(a), pdn("allowed", call_id=1)), "duplicate call_id")
        self.bad(minimal(a, pdn("allowed", call_id=1), pdn("allowed", call_id=1)), "two recorded")
        self.bad(minimal(a, pdn("allowed", call_id=9)), "no earlier")
        self.bad(minimal(pdn("allowed", call_id=1), a), "call_id")
        self.bad(minimal(a, b, pdn("allowed", call_id=2)), "no recorded decision")        # call 1 never matched to call 2's
        self.bad(minimal(a, tc("shell", {"command": "ls"}), pdn("allowed", call_id=1)), "some tool calls")
        self.bad(minimal(tc("shell", {"command": "ls"}), pdn("allowed", call_id=1)), "call_id but")
        self.bad(minimal(dict(a, call_id=True), pdn("allowed", call_id=True)), "call_id")
        self.bad(minimal(a, pdn("maybe", call_id=1)), "decision label")

    def test_without_ids_a_missing_or_orphan_decision_is_an_error_never_misattributed(self):
        c1, c2 = tc("read_file", {"path": "a"}), tc("read_file", {"path": "b"})
        self.bad(minimal(c1, c2, pdn("blocked")), "no recorded decision")
        self.bad(minimal(pdn("allowed")), "no tool call")
        self.bad(minimal(c1, pdn("allowed"), pdn("blocked")), "no tool call")

    def test_a_trailing_call_without_a_decision_is_an_explicit_incomplete_row(self):
        for status in ("stopped", "error"):
            tr = minimal(tc("read_file", {"path": "a"}), pdn("allowed"), tc("shell", {"command": "ls"}), status=status)
            c = cp.compare_trace(tr, PROPOSED)
            self.assertEqual([r.change for r in c.calls], [cp.UNCHANGED, cp.INCOMPLETE])
            self.assertIsNone(c.calls[1].recorded)
            text = cp.render(c)
            self.assertIn("INCOMPLETE", text)
            self.assertIn(f"status {status}", text)
            self.assertEqual(cp.summarize(c)["total"], 2)

    def test_our_own_calls_must_agree_with_their_raw_turn(self):
        tr, _, _ = run([call("read_file", path="a")], policy(), RecordingExecutor())
        for edit in (lambda s: s.update(tool="shell"), lambda s: s.update(args={"path": "zzz"}),
                     lambda s: s.update(model_output="junk"), lambda s: s.update(model_output={"text": "x"})):
            t = copy.deepcopy(tr)
            edit(next(s for s in t["steps"] if s["type"] == "tool_call"))
            with self.assertRaises(InputError):
                cp.compare_trace(t, PROPOSED)

    def test_structurally_invalid_traces(self):
        for bad in ([], "x", {}, {"status": "weird", "steps": []}, {"status": "completed"}, {"status": "completed", "steps": {}},
                    {"status": "completed", "steps": ["x"]}, {"status": "completed", "steps": [{"no": "type"}]}):
            self.bad(bad)


class Loading(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.d = self._t.name
        self.policy = os.path.join(self.d, "p.yaml")
        shutil.copy(os.path.join(EX, "policy-review.yaml"), self.policy)

    def write(self, name, text):
        p = os.path.join(self.d, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        return p

    def main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_a_valid_trace_over_8_mib_loads(self):
        tr = minimal(tc("read_file", {"path": "a"}), pdn("allowed"), {"type": "tool_result", "result": "x" * (9 * 1024 * 1024)})
        path = self.write("big.json", json.dumps(tr))
        self.assertGreater(os.path.getsize(path), 8 * 1024 * 1024)
        code, out, err = self.main("compare", "--trace", path, "--policy", self.policy)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("1 unchanged", out)

    def test_bad_inputs_give_a_short_diagnostic_and_no_output_or_traceback(self):
        cases = {"invalid.json": "{not json", "dupe.json": '{"status": "completed", "status": "error", "steps": []}',
                 "nan.json": '{"status": "completed", "steps": [], "x": NaN}', "empty.json": "", "list.json": "[]",
                 "deep.json": "[" * 5000, "binary.json": "\x00\x01"}
        for name, text in cases.items():
            code, out, err = self.main("compare", "--trace", self.write(name, text), "--policy", self.policy)
            self.assertEqual((code, out), (1, ""), name)
            self.assertTrue(err.startswith("agentbox: "), name)
            self.assertNotIn("Traceback", err)
            self.assertLess(len(err), 200)
        missing = self.main("compare", "--trace", os.path.join(self.d, "nope.json"), "--policy", self.policy)
        self.assertEqual((missing[0], missing[1]), (1, ""))
        good = self.write("ok.json", json.dumps(minimal()))
        bad_policy = self.write("bad.yaml", "tools: [")
        self.assertEqual(self.main("compare", "--trace", good, "--policy", bad_policy)[0], 1)
        self.assertEqual(self.main("compare", "--trace", self.d, "--policy", self.policy)[0], 1)  # a directory

    def test_output_is_safe_ascii_even_for_hostile_trace_content(self):
        hostile = "\x1b[31mRED\x1b[0m \u202e evil | `x` <b>"
        tr = minimal(tc(hostile, {"command": hostile}, extra=hostile), pdn("allowed", reason=hostile, rule_id=hostile),
                     tc("shell", {"command": "ls"}, note=hostile), pdn("blocked", rule_id="shell.not_allowed; DROP", reason=hostile))
        code, out, _ = self.main("compare", "--trace", self.write("h.json", json.dumps(tr)), "--policy", self.policy)
        self.assertEqual(code, 0)
        self.assertTrue(out.isascii())
        self.assertFalse(any(ord(ch) < 32 and ch != "\n" for ch in out))
        for leak in ("RED", "evil", "DROP", "<b>", hostile[:5]):
            self.assertNotIn(leak, out)
        self.assertIn("other", out)                                           # unrecognized tool shown only as 'other'

    def test_output_is_deterministic_and_inputs_are_byte_identical(self):
        trace = self.write("t.json", json.dumps(example_trace()))
        before = [pathlib.Path(p).read_bytes() for p in (trace, self.policy)]
        runs = {self.main("compare", "--trace", trace, "--policy", self.policy)[1] for _ in range(3)}
        self.assertEqual(len(runs), 1)
        self.assertEqual(before, [pathlib.Path(p).read_bytes() for p in (trace, self.policy)])
        self.assertEqual(sorted(os.listdir(self.d)), ["p.yaml", "t.json"])    # nothing was written


class Uncertainty(unittest.TestCase):
    """What the recorded run says about execution is quoted as it says it: uncertain stays uncertain."""

    def sim(self, state):
        tr, _ = go([sh("ls")], executor=InterruptingExecutor(state), approver=ScriptedApprover([ap.APPROVED]))
        self.assertEqual(tr["status"], "stopped")
        return tr

    def test_an_uncertain_dispatch_is_unknown_even_though_the_flag_says_executed(self):
        tr = self.sim("uncertain")
        res = next(s for s in tr["steps"] if s["type"] == "tool_result")
        self.assertEqual((res["executed"], res["execution"], res["interrupted"]), (True, "uncertain", True))   # trace unchanged
        c = cp.compare_trace(tr, PROPOSED)
        self.assertIsNone(c.calls[0].executed)
        self.assertEqual(c.calls[0].recorded, "needs_approval")
        text = cp.render(c)
        row = next(x for x in text.splitlines() if x.startswith(" 1 "))
        self.assertRegex(row, r"\s\?\s")
        self.assertNotRegex(row, r"\syes\s")
        self.assertIn("'?' means uncertain", text)

    def test_an_explicit_not_started_stays_no(self):
        c = cp.compare_trace(self.sim("not_started"), PROPOSED)
        self.assertIs(c.calls[0].executed, False)
        self.assertRegex(next(x for x in cp.render(c).splitlines() if x.startswith(" 1 ")), r"\sno\s")

    def test_a_known_failed_execution_is_still_yes(self):
        tr, _, _ = run([call("shell", command="ls")], policy(require_approval=[]),
                       RecordingExecutor(outcomes=[ToolOutcome(False, "Error: command exited with status 1")]))
        self.assertIs(cp.compare_trace(tr, PROPOSED).calls[0].executed, True)

    def test_a_missing_result_is_unknown_and_nothing_is_derived_from_approval_or_decision(self):
        tr, _ = go([sh("ls")], executor=InterruptingExecutor("uncertain"), approver=ScriptedApprover([ap.APPROVED]))
        tr["steps"] = [s for s in tr["steps"] if s["type"] != "tool_result"]          # approved, but no result recorded
        self.assertTrue(any(s["type"] == "approval" for s in tr["steps"]))
        self.assertIsNone(cp.compare_trace(tr, PROPOSED).calls[0].executed)
        blocked, _, _ = run([call("shell", command="rm x")], policy(), RecordingExecutor())
        self.assertIs(cp.compare_trace(blocked, PROPOSED).calls[0].executed, False)   # a blocked call's own record says no

    def test_timeout_metadata_is_used_only_when_present(self):
        def trace(**extra):
            return minimal(tc("shell", {"command": "ls"}, call_id=1), pdn("allowed", call_id=1),
                           {"type": "tool_result", "call_id": 1, "result": "x", "ok": False, "executed": True,
                            "after_deadline": True, **extra})
        self.assertIs(cp.compare_trace(trace(timeout_source="supervisor"), PROPOSED).calls[0].executed, True)
        self.assertIs(cp.compare_trace(trace(), PROPOSED).calls[0].executed, True)            # silent: the flag stands
        self.assertIsNone(cp.compare_trace(trace(timeout_source="host_watchdog"), PROPOSED).calls[0].executed)
        self.assertIsNone(cp.compare_trace(trace(execution="something-new"), PROPOSED).calls[0].executed)


class ResultPairing(unittest.TestCase):
    def bad(self, steps, needle):
        with self.assertRaises(InputError) as cm:
            cp.compare_trace(minimal(*steps), PROPOSED)
        self.assertIn(needle, str(cm.exception))
        self.assertLessEqual(len(str(cm.exception)), 120)

    CALL = tc("read_file", {"path": "a"}, call_id=1)
    DEC = pdn("allowed", call_id=1)

    def res(self, **kw):
        return {"type": "tool_result", "result": "r", "call_id": 1, **kw}

    def test_two_contradictory_results_for_one_call_are_rejected(self):
        self.bad([self.CALL, self.DEC, self.res(executed=True), self.res(executed=False)], "two recorded results")
        self.bad([tc("read_file", {"path": "a"}), pdn("allowed"), {"type": "tool_result", "executed": True},
                  {"type": "tool_result", "executed": False}], "two recorded results")

    def test_invalid_orphan_and_misordered_result_ids(self):
        self.bad([self.CALL, self.DEC, self.res(call_id=True)], "invalid call_id")
        self.bad([self.CALL, self.DEC, self.res(call_id=0)], "invalid call_id")
        self.bad([self.CALL, self.DEC, self.res(call_id="1")], "invalid call_id")
        self.bad([self.CALL, self.DEC, self.res(call_id=99)], "refers to no earlier")
        self.bad([self.res(), self.CALL, self.DEC], "call_id")                       # a result before any call
        self.bad([self.CALL, self.res(), self.DEC], "before its decision")
        self.bad([self.CALL, self.DEC, {"type": "tool_result", "executed": True}], "invalid call_id")   # ids mode, result has none
        self.bad([tc("read_file", {"path": "a"}), pdn("allowed"), self.res()], "call_id but")             # no-ids mode, result has one
        self.bad([tc("read_file", {"path": "a"}), {"type": "tool_result"}, pdn("allowed")], "before its decision")
        self.bad([{"type": "tool_result", "executed": True}], "no tool call")

    def test_legitimate_shapes_still_work(self):
        # no executed field (the brief's minimal format), ids out of order, an interrupted last call, other events
        steps = [self.CALL, tc("read_file", {"path": "b"}, call_id=2), pdn("blocked", call_id=2), self.DEC,
                 {"type": "note", "call_id": 1}, {"type": "approval", "call_id": 2, "outcome": "x"},
                 self.res(), {"type": "tool_result", "call_id": 2, "result": "blocked"},
                 tc("shell", {"command": "ls"}, call_id=3), pdn("allowed", call_id=3)]
        c = cp.compare_trace(minimal(*steps), PROPOSED)
        self.assertEqual([r.recorded for r in c.calls], ["allowed", "blocked", "allowed"])
        self.assertEqual([r.executed for r in c.calls], [None, None, None])                    # nothing recorded: unknown
        plain = minimal({"type": "llm", "output": "x"}, tc("read_file", {"path": "a"}), pdn("allowed"),
                        {"type": "tool_result", "result": "r", "executed": True}, tc("shell", {"command": "ls"}), pdn("allowed"))
        self.assertEqual([r.executed for r in cp.compare_trace(plain, PROPOSED).calls], [True, None])
        self.assertEqual(cp.compare_trace(minimal(self.CALL), PROPOSED).calls[0].change, cp.INCOMPLETE)

    def test_cli_reports_a_bad_result_with_a_short_message_and_no_stdout(self):
        with tempfile.TemporaryDirectory() as d:
            trace, pol_ = os.path.join(d, "t.json"), os.path.join(EX, "policy-review.yaml")
            with open(trace, "w") as fh:
                json.dump(minimal(self.CALL, self.DEC, self.res(executed=True), self.res(executed=False)), fh)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(["compare", "--trace", trace, "--policy", pol_])
        self.assertEqual((code, out.getvalue()), (1, ""))
        self.assertTrue(err.getvalue().startswith("agentbox: trace: "))
        self.assertNotIn("Traceback", err.getvalue())

    def test_lookups_are_by_one_id_map_not_repeated_scans(self):
        import inspect
        src = inspect.getsource(cp._pair)
        self.assertNotIn("any(", src)
        self.assertNotIn("next(", src)
        self.assertIn("by_id", src)


class NothingIsRun(unittest.TestCase):
    """The no-execution guarantee is enforced, not assumed: every route to execution fails the test if reached."""

    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.d = self._t.name
        hostile_paths = ["/etc/hostname", "../outside.txt", os.path.join(self.d, "must-not-be-opened")]
        tr, _, _ = run([call("read_file", path=hostile_paths[0]), call("read_file", path=hostile_paths[1]),
                        call("shell", command=f"cat {hostile_paths[2]}")], policy(), RecordingExecutor())
        self.trace = os.path.join(self.d, "t.json")
        with open(self.trace, "w") as fh:
            json.dump(tr, fh)
        self.policy = os.path.join(EX, "policy-review.yaml")
        self.hostile = hostile_paths

    def test_in_process_no_executor_docker_approver_model_subprocess_network_or_foreign_open(self):
        def boom(name):
            def _f(*a, **k):
                raise AssertionError(f"compare reached {name}")
            return _f
        opened = []
        real_open, real_os_open = open, os.open

        def watch(f, *a, **k):
            opened.append(str(f))
            return real_open(f, *a, **k)

        def watch_os(f, *a, **k):
            opened.append(str(f))
            return real_os_open(f, *a, **k)
        patches = [mock.patch("agentbox_core.sandbox.DockerExecutor.__init__", boom("DockerExecutor")),
                   mock.patch("agentbox_core.dockerio.DockerCli.__init__", boom("DockerCli")),
                   mock.patch("agentbox_core.dockerio.DockerCli.run", boom("docker run")),
                   mock.patch("agentbox_core.terminal.TerminalApprover.__init__", boom("TerminalApprover")),
                   mock.patch("agentbox_core.cli.run_agent", boom("run_agent")),
                   mock.patch("agentbox_core.controller.run_agent", boom("run_agent")),
                   mock.patch("agentbox_core.model.ScriptedModel.__init__", boom("model")),
                   mock.patch("agentbox_core.interrupts.InterruptGuard.install", boom("signal guard")),
                   mock.patch("subprocess.Popen", boom("Popen")), mock.patch("os.fork", boom("fork")),
                   mock.patch("os.system", boom("system")), mock.patch("os.execv", boom("exec")),
                   mock.patch("socket.socket", boom("socket")), mock.patch("socket.create_connection", boom("network")),
                   mock.patch("builtins.open", watch), mock.patch("os.open", watch_os)]
        with contextlib.ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(["compare", "--trace", self.trace, "--policy", self.policy])
        self.assertEqual((code, err.getvalue()), (0, ""))
        self.assertIn("Summary (3 recorded call(s))", out.getvalue())
        for p in self.hostile + ["/etc/hostname"]:
            self.assertNotIn(p, opened)                                       # a path inside the trace is never followed
        self.assertTrue({os.path.abspath(x) for x in opened if os.path.isabs(str(x)) and str(x).startswith(self.d)}
                        <= {self.trace})

    def test_real_command_with_no_docker_binary_and_no_image_record(self):
        root = os.path.join(self.d, "checkout")                               # a copy WITHOUT .agentbox/image-id
        os.mkdir(root)
        shutil.copy2(os.path.join(ROOT, "agentbox"), root)
        shutil.copytree(os.path.join(ROOT, "agentbox_core"), os.path.join(root, "agentbox_core"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        self.assertFalse(os.path.exists(os.path.join(root, ".agentbox")))
        env = {"PATH": "/nonexistent", "HOME": self.d, "LANG": "C.UTF-8"}
        r = subprocess.run([os.path.join(root, "agentbox"), "compare", "--trace", self.trace, "--policy", self.policy],
                           capture_output=True, text=True, env=env, cwd=self.d, timeout=30)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertIn("Summary (3 recorded call(s))", r.stdout)
        self.assertFalse(os.path.exists(os.path.join(root, ".agentbox")))


class Routing(unittest.TestCase):
    def cli(self, *args):
        return subprocess.run([os.path.join(ROOT, "agentbox"), *args], capture_output=True, text=True, timeout=30,
                              env={"PATH": "/nonexistent", "HOME": "/nonexistent", "LANG": "C.UTF-8"})

    def test_help_and_routing(self):
        top = self.cli("--help")
        self.assertIn("compare", top.stdout)
        sub = self.cli("compare", "--help")
        self.assertEqual(sub.returncode, 0)
        for flag in ("--trace", "--policy"):
            self.assertIn(flag, sub.stdout)
        self.assertEqual(self.cli("compare").returncode, 2)
        self.assertEqual(self.cli("compare", "--trace", "x").returncode, 2)
        self.assertEqual(self.cli("frobnicate").returncode, 2)
        red = self.cli("redteam", "--dir", "x", "--out", "/nonexistent/y")
        self.assertEqual(red.returncode, 2)                                    # "x" does not exist: a usage error
        self.assertIn("cannot list --dir", red.stderr)
        self.assertEqual(self.cli("compare", "--trace", "/nonexistent/t", "--policy", "/nonexistent/p").returncode, 1)

    def test_no_branch_falls_through_to_redteam(self):
        with open(os.path.join(ROOT, "agentbox_core", "cli.py")) as fh:
            src = fh.read()
        main_src = src.split("def main")[1]
        for command in ("run", "compare", "redteam"):
            self.assertIn(f'args.command == "{command}"', main_src)            # every route is explicit
        self.assertIn("raise SystemExit(EXIT_USAGE)", main_src)


if __name__ == "__main__":
    unittest.main()
