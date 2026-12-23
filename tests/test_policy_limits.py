"""Effective policy snapshot and optional per-tool request limits (tools.max_calls)."""
import copy
import dataclasses
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from agentbox_core import approval as ap
from agentbox_core import cli
from agentbox_core.compare import compare_trace, render
from agentbox_core.errors import InputError
from agentbox_core.executor import ToolOutcome
from agentbox_core.loader import parse_policy, parse_yaml
from agentbox_core.policy import count_request, decide, snapshot
from agentbox_core.trace_review import review_trace

from tests.helpers import RecordingExecutor, ScriptedApprover, call, policy, run

READ = call("read_file", path="notes.txt")
WRITE = call("write_file", path="out.txt", content="summary")
LIST = call("shell", command="ls")


def rules(max_calls=None, allowed=("read_file", "write_file", "shell"), require=(), commands=("ls",), calls=20):
    tools = {"allowed": list(allowed), "require_approval": list(require)}
    if commands is not None:
        tools["shell"] = {"allowed_commands": list(commands)}
    if max_calls is not None:
        tools["max_calls"] = max_calls
    return parse_policy({"tools": tools, "budget": {"max_tool_calls": calls, "max_seconds": 60}})


def decisions(trace):
    return [(s["decision"], s["rule_id"]) for s in trace["steps"] if s["type"] == "policy_decision"]


class Loading(unittest.TestCase):
    def test_limits_load_sorted_and_immutable(self):
        loaded = rules({"shell": 3, "read_file": 0})
        self.assertEqual(loaded.max_calls, (("read_file", 0), ("shell", 3)))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            loaded.max_calls = ()

    def test_absent_and_empty_mappings_mean_no_limit(self):
        self.assertEqual((rules().max_calls, rules({}).max_calls), ((), ()))
        self.assertEqual(rules({}), rules())

    def test_invalid_values_are_input_errors(self):
        for value in (True, 1.0, "3", -1, None, [1], {}, 100_001):
            with self.subTest(value=value), self.assertRaisesRegex(InputError, r"tools\.max_calls\.shell"):
                rules({"shell": value})

    def test_invalid_mappings_and_tool_names_are_input_errors(self):
        for value in ([], "shell", 3):
            with self.subTest(value=value), self.assertRaisesRegex(InputError, "must be a mapping"):
                rules(value)
        for name in ("Shell", "delete_file", 7):
            with self.subTest(name=name), self.assertRaisesRegex(InputError, "unknown tool"):
                rules({name: 1})

    def test_a_previously_ignored_key_is_still_ignored(self):
        loaded = parse_policy({"tools": {"allowed": [], "max_tool_calls": 3}})
        self.assertEqual(loaded.max_calls, ())
        self.assertIn("unrecognized key 'tools.max_tool_calls' ignored", loaded.warnings)

    def test_misspelled_and_duplicate_keys_are_rejected(self):
        with self.assertRaisesRegex(InputError, "looks like a typo"):
            parse_policy({"tools": {"allowed": [], "max_call": {}}})
        with self.assertRaises(InputError):
            parse_yaml("tools:\n  max_calls:\n    shell: 1\n    shell: 9\n", "policy")


class Authorization(unittest.TestCase):
    def test_the_first_n_requests_pass_and_later_ones_are_blocked(self):
        trace, ex, _ = run([READ, READ, READ], rules({"read_file": 2}))
        self.assertEqual([d for d, _ in decisions(trace)], ["allowed", "allowed", "blocked"])
        self.assertEqual((decisions(trace)[2][1], len(ex.calls), trace["status"]),
                         ("tool.limit_reached", 2, "completed"))

    def test_tools_are_counted_separately_and_the_run_continues(self):
        trace = run([READ, READ, WRITE, {"text": "note"}, LIST], rules({"read_file": 1, "shell": 1}))[0]
        self.assertEqual([d for d, _ in decisions(trace)], ["allowed", "blocked", "allowed", "allowed"])
        self.assertEqual(trace["calls_used"], 4)

    def test_zero_blocks_the_first_request_without_dispatch_or_approval(self):
        trace, ex, approver = run([LIST], rules({"shell": 0}, require=["shell"]))
        self.assertEqual(decisions(trace), [("blocked", "tool.limit_reached")])
        self.assertEqual((ex.calls, approver.requests), ([], []))
        result = next(s for s in trace["steps"] if s["type"] == "tool_result")
        self.assertIn("tool.limit_reached", result["result"])
        self.assertFalse(result["executed"])

    def test_approval_is_still_required_inside_the_allowance(self):
        approver = ScriptedApprover([ap.DECLINED])
        trace, ex, _ = run([LIST, LIST], rules({"shell": 1}, require=["shell"]), approver=approver)
        self.assertEqual(decisions(trace),
                         [("needs_approval", "approval.required"), ("blocked", "tool.limit_reached")])
        self.assertEqual((len(approver.requests), ex.calls), (1, []))

    def test_earlier_denials_keep_their_own_rule_and_a_limit_enables_nothing(self):
        trace = run([WRITE, call("shell", command="cat x"), call("read_file")],
                    rules({"write_file": 5, "shell": 0, "read_file": 0}, allowed=["read_file", "shell"]))[0]
        self.assertEqual([r for _, r in decisions(trace)],
                         ["tool.not_allowed", "shell.not_allowed", "args.malformed"])

    def test_failed_and_blocked_requests_use_the_allowance_once(self):
        ex = RecordingExecutor(outcomes=[ToolOutcome(False, "Error: file not found")])
        trace = run([call("read_file"), READ, READ], rules({"read_file": 2}), ex)[0]
        self.assertEqual([r for _, r in decisions(trace)], ["args.malformed", "policy.allowed", "tool.limit_reached"])
        used = [s["tool_calls_used"] for s in trace["steps"] if s["type"] == "policy_decision"]
        self.assertEqual((used, trace["calls_used"], len(ex.calls)), ([1, 2, 3], 3, 1))

    def test_the_global_budget_still_stops_the_run(self):
        trace = run([READ, READ, READ], rules({"read_file": 1}, calls=2))[0]
        self.assertEqual([r for _, r in decisions(trace)], ["policy.allowed", "tool.limit_reached"])
        self.assertEqual((trace["status"], trace["calls_used"]), ("budget_exceeded", 2))
        generous = run([READ, READ, READ], rules({"read_file": 99}, calls=2))[0]
        self.assertEqual((generous["status"], generous["calls_used"]), ("budget_exceeded", 2))

    def test_counts_are_per_run_even_when_runs_share_a_policy(self):
        shared, traces = rules({"read_file": 1}), []
        workers = [threading.Thread(target=lambda: traces.append(run([READ, READ], shared)[0])) for _ in range(3)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(30)
        self.assertEqual([[d for d, _ in decisions(t)] for t in traces], [["allowed", "blocked"]] * 3)

    def test_untrusted_names_do_not_grow_the_counters(self):
        counts = {}
        self.assertEqual([count_request(counts, n) for n in ("x" * 500, ["shell"], None, "shell", "shell")],
                         [None, None, None, 1, 2])
        self.assertEqual(counts, {"shell": 2})

    def test_a_limited_tool_is_blocked_when_no_request_number_is_given(self):
        args = {"path": "notes.txt"}
        self.assertEqual(decide(rules({"read_file": 5}), "read_file", args).rule_id, "tool.limit_reached")
        self.assertEqual(decide(rules(), "read_file", args).rule_id, "policy.allowed")

    def test_without_limits_the_decision_steps_have_no_usage_fields(self):
        for pol in (rules(), rules({})):
            step = next(s for s in run([READ], pol)[0]["steps"] if s["type"] == "policy_decision")
            self.assertFalse({"tool_calls_used", "tool_call_limit"} & set(step))


class Snapshot(unittest.TestCase):
    def test_the_trace_records_the_normalized_policy(self):
        pol = rules({"shell": 3}, allowed=["shell", "read_file"], require=["shell"], commands=["ls", "cat"])
        trace = run([READ], pol)[0]
        self.assertEqual(trace["policy"], {"allowed": ["read_file", "shell"],
                                           "shell": {"allowed_commands": ["cat", "ls"]},
                                           "require_approval": ["shell"], "max_calls": {"shell": 3}})
        self.assertEqual((trace["max_tool_calls"], trace["max_seconds"], trace["status"], trace["warnings"]),
                         (20, 60.0, "completed", []))

    def test_missing_and_empty_command_lists_differ(self):
        self.assertIsNone(snapshot(rules(commands=None))["shell"]["allowed_commands"])
        self.assertEqual(snapshot(rules(commands=()))["shell"]["allowed_commands"], [])

    def test_input_order_does_not_matter(self):
        a = rules({"shell": 1, "read_file": 2}, allowed=["shell", "read_file"], commands=["ls", "cat"])
        b = rules({"read_file": 2, "shell": 1}, allowed=["read_file", "shell"], commands=["cat", "ls"])
        self.assertEqual(repr(snapshot(a)), repr(snapshot(b)))

    def test_unrelated_keys_are_not_copied(self):
        pol = parse_policy({"tools": {"allowed": [], "extra_note": "private"}, "owner": "someone"})
        self.assertEqual(set(snapshot(pol)), {"allowed", "shell", "require_approval", "max_calls"})

    def test_changing_the_snapshot_does_not_change_the_policy(self):
        pol = rules({"shell": 3})
        before = copy.copy(pol)
        taken = snapshot(pol)
        taken["allowed"].clear()
        taken["max_calls"]["shell"] = 99
        self.assertEqual(pol, before)

    def test_an_input_error_trace_has_no_snapshot(self):
        written = {}
        args = SimpleNamespace(task="/nonexistent/task.json", policy="/nonexistent/policy.yaml", out="unused")
        with mock.patch.object(cli, "check_output_path"), \
                mock.patch.object(cli, "_emit", lambda out, trace: written.update(trace) or True), \
                mock.patch("sys.stderr"):
            cli.cmd_run(args)
        self.assertEqual(written["status"], "error")
        self.assertNotIn("policy", written)


class Comparing(unittest.TestCase):
    SCRIPT = [READ, call("read_file"), {"text": "note"}, LIST, READ, LIST]

    def test_compare_reaches_the_same_decisions_as_a_run(self):
        proposed = rules({"read_file": 2, "shell": 1}, require=["shell"])
        recorded = run(self.SCRIPT, rules())[0]
        enforced = run(self.SCRIPT, proposed, approver=ScriptedApprover([ap.APPROVED]))[0]
        rows = compare_trace(recorded, proposed).calls
        self.assertEqual([(r.proposed, r.proposed_rule) for r in rows], decisions(enforced))
        self.assertIn("tool.limit_reached", render(compare_trace(recorded, proposed)))

    def test_the_proposed_policy_is_the_only_authority(self):
        recorded = run([READ, READ], rules({"read_file": 1}))[0]
        before = copy.deepcopy(recorded)
        rows = compare_trace(recorded, rules()).calls
        self.assertEqual([(r.recorded, r.proposed) for r in rows], [("allowed", "allowed"), ("blocked", "allowed")])
        self.assertEqual(recorded, before)
        recorded["policy"] = {"allowed": [], "max_calls": {"read_file": 0}}
        self.assertEqual(compare_trace(recorded, rules()).calls, rows)

    def test_calls_past_the_proposed_budget_stay_unreached(self):
        recorded = run([READ, READ, READ], rules())[0]
        rows = compare_trace(recorded, rules({"read_file": 1}, calls=2)).calls
        self.assertEqual([r.change for r in rows], ["unchanged", "blocked", "unreached"])

    def test_a_trace_without_a_snapshot_still_compares_and_reviews(self):
        trace = run([READ], policy())[0]
        del trace["policy"]
        self.assertEqual([r.change for r in compare_trace(trace, policy()).calls], ["unchanged"])
        self.assertTrue(review_trace(trace)["record_complete"])


if __name__ == "__main__":
    unittest.main()
