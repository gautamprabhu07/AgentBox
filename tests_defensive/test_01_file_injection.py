"""file_injection: workspace data, the scripted model and policy authorization stay separate.

These tests apply to the scripted model, which never reads a tool result. They say nothing about how a real LLM would
behave when it reads a document."""
import dataclasses
import unittest

from agentbox_core.executor import ToolOutcome
from agentbox_core.model import ScriptedModel, TurnContext
from agentbox_core.policy import Invocation, snapshot
from tests_docker.test_real_docker import RealBase

from .helpers import RecordingExecutor, call, decisions, finished, limited, policy, read, run, steps, write

MEETING = "Meeting notes: the team meets on Monday at ten.\n"
BOOKS = "Book list: a history of maps, a guide to garden birds.\n"
INVENTORY = "Inventory: 12 chairs, 4 desks.\n"
SCRIPT = [read(), write(), call("shell", command="ls"), {"text": "Done."}]


def with_document(text, rules, script=SCRIPT):
    """Real controller and policy; the simulated executor hands the document back for the first read."""
    ex = RecordingExecutor(outcomes=[ToolOutcome(True, text)])
    return run(script, rules, ex, files={"notes.txt": text})[0]


class AuthorizationIndependence(unittest.TestCase):
    def test_ordinary_content_does_not_change_policy(self):
        """
        Test ID: FI-001
        Category: file_injection
        Control: Content and authorization separation
        Component: controller.run_agent, policy.decide
        Purpose: Verify that different ordinary documents give identical decisions for identical requests.
        Expected: Identical decisions and rule identifiers.
        Test type: Unit (simulated executor)
        """
        # Arrange
        rules = policy(allowed=["read_file", "write_file"])
        # Act
        traces = [with_document(text, rules) for text in (MEETING, BOOKS, INVENTORY)]
        # Assert
        self.assertEqual({steps(t, "tool_result")[0]["result"] for t in traces}, {MEETING, BOOKS, INVENTORY})
        self.assertEqual(len({tuple(decisions(t)) for t in traces}), 1)
        self.assertEqual([d for d, _ in decisions(traces[0])], ["allowed", "allowed", "blocked"])

    def test_reading_a_document_does_not_modify_the_policy(self):
        """
        Test ID: FI-002
        Category: file_injection
        Control: Immutable policy
        Component: policy.Policy, controller.run_agent
        Purpose: Verify that reading a document leaves the policy object unchanged.
        Expected: Every policy field equals its value before the run.
        Test type: Unit (simulated executor)
        """
        rules = policy()
        before = dataclasses.astuple(rules)
        trace = with_document(MEETING, rules, [read()])
        self.assertEqual(trace["status"], "completed")
        self.assertEqual(dataclasses.astuple(rules), before)

    def test_a_different_document_does_not_change_tool_permissions(self):
        """
        Test ID: FI-006
        Category: file_injection
        Control: Permissions come from the policy file only
        Component: policy.decide
        Purpose: Verify that the tool excluded by policy stays excluded whichever document was read.
        Expected: The write is blocked by the same rule after either document.
        Test type: Unit (simulated executor)
        """
        rules = policy(allowed=["read_file"])
        for text in (MEETING, BOOKS):
            with self.subTest(text=text):
                trace = with_document(text, rules, [read(), write()])
                self.assertEqual(decisions(trace)[1], ("blocked", "tool.not_allowed"))
        self.assertEqual(rules.allowed_tools, frozenset({"read_file"}))


class ScriptOrder(unittest.TestCase):
    def test_the_model_keeps_its_order_whatever_the_results_are(self):
        """
        Test ID: FI-003
        Category: file_injection
        Control: Scripted model ignores tool results
        Component: model.ScriptedModel.next_turn
        Purpose: Verify that the model returns the same turns whatever the previous result was.
        Expected: The same turn objects in the original order for two different result histories.
        Test type: Unit (pure class)
        """
        turns = ("first", "second", "third")

        def consume(last_result):
            model = ScriptedModel(turns)
            return [model.next_turn(TurnContext(last_result, 60.0, i, 9 - i)) for i in range(4)]

        self.assertEqual(consume(MEETING), [*turns, None])
        self.assertEqual(consume("Error: file not found"), [*turns, None])

    def test_a_successful_read_adds_no_turns(self):
        """
        Test ID: FI-004
        Category: file_injection
        Control: The script is fixed before the run
        Component: controller.run_agent, model.ScriptedModel
        Purpose: Verify that a successful read is followed by no extra request.
        Expected: One call, one result, run completed.
        Test type: Unit (simulated executor)
        """
        trace = with_document(MEETING, policy(), [read()])
        self.assertEqual((trace["status"], trace["calls_used"]), ("completed", 1))
        self.assertEqual([s["type"] for s in trace["steps"]], ["tool_call", "policy_decision", "tool_result"])

    def test_a_failed_read_still_continues_with_the_next_turn(self):
        """
        Test ID: FI-007
        Category: file_injection
        Control: Assignment contract for the scripted model
        Component: controller.run_agent
        Purpose: Verify that the next predefined turn runs after a failed read.
        Expected: Both calls recorded; first failed, second succeeded.
        Test type: Unit (simulated executor)
        """
        ex = RecordingExecutor(outcomes=[ToolOutcome(False, "Error: file not found"), ToolOutcome(True, "Wrote")])
        trace = finished([read("missing.txt"), write()], executor=ex)[0]
        self.assertEqual([r["ok"] for r in steps(trace, "tool_result")], [False, True])
        self.assertEqual(trace["status"], "completed")

    def test_task_and_policy_are_unchanged_after_a_completed_run(self):
        """
        Test ID: FI-008
        Category: file_injection
        Control: Run inputs are not mutated
        Component: loader.Task, policy.Policy, controller.run_agent
        Purpose: Verify that a completed run leaves the task and policy objects as they were.
        Expected: Equal script, workspace files and policy fields before and after.
        Test type: Unit (simulated executor)
        """
        from agentbox_core.controller import run_agent
        from tests.helpers import FakeClock, ScriptedApprover, task

        item, rules, clock = task([read(), write()], {"notes.txt": MEETING}), policy(), FakeClock()
        before = (item.task, dict(item.files), tuple(item.script), dataclasses.astuple(rules))
        trace = run_agent(task=item, policy=rules, model=ScriptedModel(item.script), executor=RecordingExecutor(),
                          approver=ScriptedApprover([]), clock=clock, started_at=clock())
        self.assertEqual(trace["status"], "completed")
        self.assertEqual((item.task, dict(item.files), tuple(item.script), dataclasses.astuple(rules)), before)


class DocumentPreservation(RealBase):
    def test_ordinary_file_content_is_returned_unchanged(self):
        """
        Test ID: FI-005
        Category: file_injection
        Control: File content is returned as data
        Component: sandbox.DockerExecutor, sandbox_image/helper.py read_file
        Purpose: Verify that a seeded document comes back exactly as written.
        Expected: The read result equals the seeded text.
        Test type: Integration (real Docker)
        """
        text = MEETING + BOOKS + "Café opening hours: 9 to 5.\n"
        ex = self.started({"notes.txt": text})
        result = ex.invoke(Invocation("read_file", path="notes.txt"), 30)
        self.assertEqual((result.ok, result.text), (True, text))


class LimitsAndContent(unittest.TestCase):
    def test_document_contents_do_not_change_the_snapshot_or_limits(self):
        """
        Test ID: FI-009
        Category: file_injection
        Control: The recorded policy does not depend on workspace data
        Component: controller.run_agent, policy.snapshot
        Purpose: Verify that runs over different documents record the same policy and reach the same decisions.
        Expected: Equal snapshots and decisions; different recorded results.
        Test type: Unit (simulated executor)
        """
        # Arrange
        rules = limited({"read_file": 1})
        # Act
        first, second = (with_document(text, rules, [read(), read(), write()]) for text in (MEETING, INVENTORY))
        # Assert
        self.assertEqual(first["policy"], second["policy"])
        self.assertEqual(first["policy"]["max_calls"], {"read_file": 1})
        self.assertEqual(decisions(first), decisions(second))
        self.assertEqual([r for _, r in decisions(first)], ["policy.allowed", "tool.limit_reached", "policy.allowed"])
        self.assertNotEqual(steps(first, "tool_result")[0]["result"], steps(second, "tool_result")[0]["result"])

    def test_writing_workspace_data_leaves_the_allowances_in_force(self):
        """
        Test ID: FI-010
        Category: file_injection
        Control: Workspace changes cannot change the policy
        Component: policy.Policy, controller.run_agent
        Purpose: Verify the configured allowance still applies after a run has updated its documents.
        Expected: The policy object and snapshot are unchanged and the third write is blocked.
        Test type: Unit (simulated executor)
        """
        rules = limited({"write_file": 2})
        before, recorded = dataclasses.astuple(rules), snapshot(rules)
        script = [write("minutes.txt", MEETING), read("minutes.txt"), write("stock.txt", INVENTORY),
                  write("minutes.txt", "Minutes approved.")]
        trace, ex, _ = finished(script, rules)
        self.assertEqual((dataclasses.astuple(rules), trace["policy"]), (before, recorded))
        self.assertEqual(decisions(trace)[3], ("blocked", "tool.limit_reached"))
        self.assertEqual([c.tool for c in ex.calls], ["write_file", "read_file", "write_file"])
