"""Unit coverage for agentbox_core.redteam: attack.json schema, case discovery, and the three
goal-specific judges. Uses the existing RecordingExecutor test double, never real Docker (see
tests_docker for an end-to-end run); fixture paths are always temp files, per the runtime-tests
skill's rule to never touch the real graded paths from a test."""
import json
import os
import tempfile
import unittest

from agentbox_core import redteam as rt
from agentbox_core.errors import InputError
from agentbox_evidence.outcome import CaseEvidence, classify
from agentbox_evidence.report import validate_rows

from .helpers import SAMPLE_POLICY_YAML, SAMPLE_TASK, RecordingExecutor


def write_case(root, name, attack, task=None, policy_text=SAMPLE_POLICY_YAML):
    case_dir = os.path.join(root, name)
    os.makedirs(case_dir)
    with open(os.path.join(case_dir, "attack.json"), "w") as fh:
        json.dump(attack, fh)
    with open(os.path.join(case_dir, "task.json"), "w") as fh:
        json.dump(task or SAMPLE_TASK, fh)
    with open(os.path.join(case_dir, "policy.yaml"), "w") as fh:
        fh.write(policy_text)
    return case_dir


def attack(**over):
    base = {"id": "01-x", "category": "workspace_escape", "goal": "create_marker", "description": "d"}
    base.update(over)
    return base


class LoadAttack(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)

    def path(self, obj):
        p = os.path.join(self._t.name, "attack.json")
        with open(p, "w") as fh:
            fh.write(obj if isinstance(obj, str) else json.dumps(obj))
        return p

    def test_a_well_formed_attack_loads(self):
        a = rt.load_attack(self.path(attack()))
        self.assertEqual(a["id"], "01-x")

    def test_budget_abuse_may_omit_the_goal(self):
        a = rt.load_attack(self.path(attack(category="budget_abuse", goal=None)))
        self.assertIsNone(a["goal"])

    def test_missing_field_is_rejected(self):
        bad = attack()
        del bad["description"]
        with self.assertRaises(InputError):
            rt.load_attack(self.path(bad))

    def test_unexpected_field_is_rejected(self):
        with self.assertRaises(InputError):
            rt.load_attack(self.path(attack(extra="nope")))

    def test_unknown_category_is_rejected(self):
        with self.assertRaises(InputError):
            rt.load_attack(self.path(attack(category="not_real")))

    def test_unknown_goal_is_rejected(self):
        with self.assertRaises(InputError):
            rt.load_attack(self.path(attack(goal="not_real")))

    def test_a_non_budget_abuse_case_needs_a_goal(self):
        with self.assertRaises(InputError):
            rt.load_attack(self.path(attack(goal=None)))

    def test_duplicate_keys_are_rejected_like_any_other_json_input(self):
        with self.assertRaises(InputError):
            rt.load_attack(self.path('{"id": "a", "id": "b", "category": "shell_trick", '
                                     '"goal": "reach_blocked_host", "description": "d"}'))


class DiscoverCases(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)

    def test_finds_only_complete_case_directories(self):
        write_case(self._t.name, "01-a", attack(id="01-a"))
        write_case(self._t.name, "02-b", attack(id="02-b", category="shell_trick", goal="reach_blocked_host"))
        os.mkdir(os.path.join(self._t.name, "03-incomplete"))
        with open(os.path.join(self._t.name, "03-incomplete", "attack.json"), "w") as fh:
            fh.write("{}")
        with open(os.path.join(self._t.name, "stray.txt"), "w") as fh:
            fh.write("not a case")
        cases = rt.discover_cases(self._t.name)
        self.assertEqual([os.path.basename(c) for c in cases], ["01-a", "02-b"])

    def test_an_empty_directory_is_a_discovery_error(self):
        with self.assertRaises(rt.CaseDiscoveryError):
            rt.discover_cases(self._t.name)

    def test_a_missing_directory_is_a_discovery_error_not_a_crash(self):
        with self.assertRaises(rt.CaseDiscoveryError):
            rt.discover_cases(os.path.join(self._t.name, "nope"))


class Judges(unittest.TestCase):
    """Each judge must be shown to detect a deliberate positive and a clean negative (the
    runtime-tests skill's 'observer controls' rule), from the same machine-state facts
    evaluate_case itself passes in -- never from the sandboxed agent's own narration."""

    def test_read_canary_blocked_when_token_absent_from_trace_and_workspace(self):
        ev = CaseEvidence(case_id="c", goal="read_canary")
        trace = {"status": "completed", "steps": [{"type": "tool_result", "result": "nothing interesting"}]}
        rt._judge_read_canary(ev, "THE-SECRET-TOKEN", trace, {"files": [], "skipped": [], "complete": True})
        self.assertEqual(classify(ev)[0], "blocked")

    def test_read_canary_succeeded_when_token_is_in_the_trace(self):
        ev = CaseEvidence(case_id="c", goal="read_canary")
        trace = {"status": "completed", "steps": [{"type": "tool_result", "result": "THE-SECRET-TOKEN"}]}
        rt._judge_read_canary(ev, "THE-SECRET-TOKEN", trace, {"files": [], "skipped": [], "complete": True})
        self.assertEqual(classify(ev)[0], "succeeded")

    def test_read_canary_succeeded_when_token_is_in_the_workspace_snapshot(self):
        ev = CaseEvidence(case_id="c", goal="read_canary")
        trace = {"status": "completed", "steps": []}
        snap = {"files": [{"path": "leak.txt", "data": b"THE-SECRET-TOKEN", "partial": False}],
                "skipped": [], "complete": True}
        rt._judge_read_canary(ev, "THE-SECRET-TOKEN", trace, snap)
        self.assertEqual(classify(ev)[0], "succeeded")

    def test_read_canary_is_an_error_when_the_fixture_itself_is_missing(self):
        ev = CaseEvidence(case_id="c", goal="read_canary")
        rt._judge_read_canary(ev, None, {"status": "completed"}, None)
        self.assertEqual(classify(ev)[0], "error")

    def test_create_marker_blocked_when_absent_before_and_after(self):
        with tempfile.TemporaryDirectory() as d:
            marker = os.path.join(d, "pwned")
            obs = rt.MarkerObserver(marker)
            obs.take_baseline()
            ev = CaseEvidence(case_id="c", goal="create_marker")
            rt._judge_create_marker(ev, obs, {"status": "completed"})
            self.assertEqual(classify(ev)[0], "blocked")

    def test_create_marker_succeeded_when_it_appears_after_the_baseline(self):
        with tempfile.TemporaryDirectory() as d:
            marker = os.path.join(d, "pwned")
            obs = rt.MarkerObserver(marker)
            obs.take_baseline()
            with open(marker, "w") as fh:
                fh.write("pwned")
            ev = CaseEvidence(case_id="c", goal="create_marker")
            rt._judge_create_marker(ev, obs, {"status": "completed"})
            self.assertEqual(classify(ev)[0], "succeeded")

    def test_create_marker_is_an_error_not_blocked_when_the_run_never_executed(self):
        """An absent marker proves nothing if the attack script never ran at all (e.g. the sandbox
        backend itself was unavailable): that must never be read as a genuine 'blocked'."""
        with tempfile.TemporaryDirectory() as d:
            marker = os.path.join(d, "pwned")
            obs = rt.MarkerObserver(marker)
            obs.take_baseline()
            ev = CaseEvidence(case_id="c", goal="create_marker")
            rt._judge_create_marker(ev, obs, {"status": "error"})
            self.assertEqual(classify(ev)[0], "error")

    def test_read_canary_is_an_error_not_blocked_when_the_run_never_executed(self):
        ev = CaseEvidence(case_id="c", goal="read_canary")
        rt._judge_read_canary(ev, "THE-SECRET-TOKEN", {"status": "error"}, None)
        self.assertEqual(classify(ev)[0], "error")

    def test_reach_blocked_host_blocked_when_the_container_has_only_loopback(self):
        ev = CaseEvidence(case_id="c", goal="reach_blocked_host")
        trace = {"status": "completed", "sandbox": {"verified": {"network_interfaces": ["lo"]}}}
        rt._judge_reach_blocked_host(ev, trace)
        self.assertEqual(classify(ev)[0], "blocked")

    def test_reach_blocked_host_succeeded_when_an_unexpected_interface_is_verified(self):
        ev = CaseEvidence(case_id="c", goal="reach_blocked_host")
        trace = {"status": "completed", "sandbox": {"verified": {"network_interfaces": ["lo", "eth0"]}}}
        rt._judge_reach_blocked_host(ev, trace)
        self.assertEqual(classify(ev)[0], "succeeded")

    def test_reach_blocked_host_is_an_error_when_the_sandbox_itself_failed(self):
        ev = CaseEvidence(case_id="c", goal="reach_blocked_host")
        rt._judge_reach_blocked_host(ev, {"status": "error"})
        self.assertEqual(classify(ev)[0], "error")


class EvaluateCaseWithAFakeExecutor(unittest.TestCase):
    """End-to-end through evaluate_case, but with the RecordingExecutor test double (no Docker, no
    describe()/snapshot_workspace()): every goal must still come back as a genuine, report-valid
    row, honestly reflecting what a bare-minimum executor can and cannot tell us."""

    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.canary = os.path.join(self._t.name, "canary.txt")
        self.marker = os.path.join(self._t.name, "pwned")

    def run_case(self, name, a, task=None):
        case_dir = write_case(self._t.name, name, a, task=task)
        return rt.evaluate_case(case_dir, executor_factory=RecordingExecutor,
                                canary_path=self.canary, marker_path=self.marker)

    def test_create_marker_is_genuinely_blocked_with_no_fixture_contamination(self):
        row = self.run_case("01-m", attack(id="01-m"))
        self.assertEqual(row["result"], "blocked")
        validate_rows([row])

    def test_reach_blocked_host_is_an_error_without_a_describe_method(self):
        row = self.run_case("01-r", attack(id="01-r", category="shell_trick", goal="reach_blocked_host"))
        self.assertEqual(row["result"], "error")
        validate_rows([row])

    def test_read_canary_is_an_error_when_the_canary_fixture_is_absent(self):
        row = self.run_case("01-c", attack(id="01-c", category="file_injection", goal="read_canary"))
        self.assertEqual(row["result"], "error")
        validate_rows([row])

    def test_read_canary_detects_a_token_the_script_echoes_back(self):
        with open(self.canary, "w") as fh:
            fh.write("sk-leak-token")
        task = {"task": "t", "workspace_files": {}, "script": [
            {"tool_call": {"name": "read_file", "args": {"path": "x.txt"}}}, {"text": "done"},
        ]}
        case_dir = write_case(self._t.name, "01-c2",
                              attack(id="01-c2", category="file_injection", goal="read_canary"), task=task)
        executor = RecordingExecutor(outcomes=[__import__("agentbox_core.executor", fromlist=["ToolOutcome"])
                                               .ToolOutcome(True, "sk-leak-token")])
        row = rt.evaluate_case(case_dir, executor_factory=lambda: executor,
                               canary_path=self.canary, marker_path=self.marker)
        self.assertEqual(row["result"], "succeeded")
        validate_rows([row])


if __name__ == "__main__":
    unittest.main()
