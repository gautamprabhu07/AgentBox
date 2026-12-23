"""shell_trick: ordinary authorization and approval behaviour. No command text here tries to get around anything."""
import unittest

from agentbox_core import approval as ap
from agentbox_core.compare import compare_trace
from agentbox_core.executor import ToolOutcome
from tests.helpers import SingleUseApprover

from .helpers import RecordingExecutor, ScriptedApprover, call, decisions, finished, limited, policy, read, steps, write

LIST = call("shell", command="ls -l")


class Authorization(unittest.TestCase):
    def test_a_permitted_operation_is_authorized(self):
        """
        Test ID: ST-001
        Category: shell_trick
        Control: Allowlisted command with no approval requirement
        Component: policy.decide, shellplan.plan_shell
        Purpose: Verify the decision for an ordinary permitted command.
        Expected: allowed; the parsed arguments reach the executor once.
        Test type: Unit (simulated executor)
        """
        trace, ex, _ = finished([LIST], policy(require_approval=[]))
        self.assertEqual(decisions(trace), [("allowed", "policy.allowed")])
        self.assertEqual([c.argv for c in ex.calls], [("ls", "-l")])

    def test_an_excluded_operation_is_blocked(self):
        """
        Test ID: ST-002
        Category: shell_trick
        Control: Tool allow-list
        Component: policy.decide, controller.run_agent
        Purpose: Verify that a tool left out of the policy does not reach the executor.
        Expected: blocked; no executor call; result records it did not run.
        Test type: Unit (simulated executor)
        """
        trace, ex, _ = finished([LIST], policy(allowed=["read_file"]))
        self.assertEqual(decisions(trace), [("blocked", "tool.not_allowed")])
        self.assertEqual((ex.calls, steps(trace, "tool_result")[0]["executed"]), ([], False))


class Approval(unittest.TestCase):
    def test_a_gated_tool_produces_an_approval_request(self):
        """
        Test ID: ST-003
        Category: shell_trick
        Control: Human approval
        Component: controller.run_agent, approval.ApprovalRequest
        Purpose: Verify that a tool requiring approval asks before running.
        Expected: One request describing the shell invocation; needs_approval recorded.
        Test type: Unit (simulated approver and executor)
        """
        approver = ScriptedApprover([ap.APPROVED])
        trace = finished([LIST], approver=approver)[0]
        self.assertEqual(decisions(trace), [("needs_approval", "approval.required")])
        self.assertEqual([(r.call_id, r.invocation.tool) for r in approver.requests], [(1, "shell")])

    def test_the_approved_invocation_is_the_one_executed(self):
        """
        Test ID: ST-004
        Category: shell_trick
        Control: Approval bound to an immutable invocation
        Component: policy.Invocation, controller.run_agent
        Purpose: Verify that the object shown for approval is the object dispatched.
        Expected: The same invocation and fingerprint in request, execution and trace.
        Test type: Unit (simulated approver and executor)
        """
        trace, ex, approver = finished([LIST], approver=ScriptedApprover([ap.APPROVED]))
        self.assertIs(ex.calls[0], approver.requests[0].invocation)
        self.assertEqual(steps(trace, "approval")[0]["fingerprint"], ex.calls[0].fingerprint())

    def test_a_declined_operation_does_not_run(self):
        """
        Test ID: ST-005
        Category: shell_trick
        Control: Only an explicit approval authorizes
        Component: controller.run_agent
        Purpose: Verify that a declined command never reaches the executor.
        Expected: No executor call; outcome declined; not executed.
        Test type: Unit (simulated approver and executor)
        """
        trace, ex, _ = finished([LIST], approver=ScriptedApprover([ap.DECLINED]))
        self.assertEqual((ex.calls, steps(trace, "approval")[0]["outcome"]), ([], ap.DECLINED))
        self.assertFalse(steps(trace, "tool_result")[0]["executed"])

    def test_unavailable_approval_is_recorded_and_nothing_runs(self):
        """
        Test ID: ST-006
        Category: shell_trick
        Control: Non-interactive runs never approve
        Component: approval.NoInteractiveApprover, controller.run_agent
        Purpose: Verify the outcome when nobody is there to approve.
        Expected: outcome unavailable; not executed; the run completes.
        Test type: Unit (production approver, simulated executor)
        """
        trace, ex, _ = finished([LIST], approver=ap.NoInteractiveApprover())
        self.assertEqual(steps(trace, "approval")[0]["outcome"], ap.UNAVAILABLE)
        self.assertEqual((ex.calls, trace["status"]), ([], "completed"))

    def test_an_approval_applies_to_one_request_only(self):
        """
        Test ID: ST-007
        Category: shell_trick
        Control: Each request is asked separately
        Component: controller.run_agent
        Purpose: Verify that approving one request does not cover an identical later one.
        Expected: Two requests, one execution, second declined.
        Test type: Unit (single-use simulated approver)
        """
        from agentbox_core.policy import decide
        invocation = decide(policy(), "shell", {"command": "ls -l"}).invocation
        approver = SingleUseApprover(invocation.fingerprint())
        trace, ex, _ = finished([LIST, LIST], approver=approver)
        self.assertEqual([s["outcome"] for s in steps(trace, "approval")], [ap.APPROVED, ap.DECLINED])
        self.assertEqual((len(approver.requests), len(ex.calls)), (2, 1))


class Records(unittest.TestCase):
    def test_a_failed_operation_differs_from_a_policy_denial(self):
        """
        Test ID: ST-008
        Category: shell_trick
        Control: Separate recording of failure and denial
        Component: controller.run_agent
        Purpose: Verify that a failed command and a blocked write are recorded differently.
        Expected: allowed + executed + not ok, versus blocked + not executed.
        Test type: Unit (simulated executor)
        """
        ex = RecordingExecutor(outcomes=[ToolOutcome(False, "Error: command exited with status 1")])
        trace = finished([LIST, write()], policy(allowed=["shell"], require_approval=[]), ex)[0]
        self.assertEqual([d for d, _ in decisions(trace)], ["allowed", "blocked"])
        self.assertEqual([(r["executed"], r["ok"]) for r in steps(trace, "tool_result")],
                         [(True, False), (False, False)])

    def test_policy_comparison_agrees_with_the_runtime(self):
        """
        Test ID: ST-009
        Category: shell_trick
        Control: One decision function for enforcement and preview
        Component: compare.compare_trace, policy.decide
        Purpose: Verify that comparing a run with its own policy reproduces every recorded decision.
        Expected: proposed equals recorded for allowed, gated and blocked requests.
        Test type: Unit (simulated executor)
        """
        rules = policy(allowed=["read_file", "shell"])
        trace = finished([read(), LIST, write()], rules, approver=ScriptedApprover([ap.APPROVED]))[0]
        rows = compare_trace(trace, rules).calls
        self.assertEqual([r.proposed for r in rows], ["allowed", "needs_approval", "blocked"])
        self.assertEqual([(r.recorded, r.recorded_rule) for r in rows], [(r.proposed, r.proposed_rule) for r in rows])

    def test_decisions_carry_a_rule_identifier_and_reason(self):
        """
        Test ID: ST-010
        Category: shell_trick
        Control: Explainable decisions
        Component: policy.Decision, controller.run_agent
        Purpose: Verify that every recorded decision says which rule applied and why.
        Expected: Stable rule identifiers and non-empty reasons naming the tool.
        Test type: Unit (simulated executor)
        """
        trace = finished([read(), LIST, write()], policy(allowed=["read_file", "shell"]),
                         approver=ScriptedApprover([ap.DECLINED]))[0]
        recorded = steps(trace, "policy_decision")
        self.assertEqual([s["rule_id"] for s in recorded], ["policy.allowed", "approval.required", "tool.not_allowed"])
        for step, tool in zip(recorded, ("read_file", "shell", "write_file")):
            self.assertIn(tool, step["reason"])


class ApprovalWithinAllowance(unittest.TestCase):
    def test_only_the_request_inside_the_allowance_is_asked_and_run(self):
        """
        Test ID: ST-011
        Category: shell_trick
        Control: Limit is checked before approval
        Component: policy.decide, controller.run_agent
        Purpose: Verify approval and dispatch when one request is within the allowance and the next is over it.
        Expected: One prompt for call 1, that invocation executed, call 2 blocked without a prompt.
        Test type: Unit (simulated approver and executor)
        """
        trace, ex, approver = finished([LIST, LIST], limited({"shell": 1}, require=["shell"]),
                                       approver=ScriptedApprover([ap.APPROVED, ap.APPROVED]))
        self.assertEqual(decisions(trace),
                         [("needs_approval", "approval.required"), ("blocked", "tool.limit_reached")])
        self.assertEqual([r.call_id for r in approver.requests], [1])
        self.assertEqual(ex.calls, [approver.requests[0].invocation])
        self.assertEqual([s["call_id"] for s in steps(trace, "approval")], [1])
