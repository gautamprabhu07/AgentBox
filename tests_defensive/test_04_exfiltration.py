"""exfiltration: confidentiality settings and output handling. No network traffic is generated and no listener is
opened; the network tests check CONFIGURATION only. Live isolation is covered by tests_docker."""
import json
import os
import stat
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from agentbox_core import cli, controller
from agentbox_core import sandbox as sb
from agentbox_core.trace_review import describe_trace, review_trace
from agentbox_evidence import outcome as oc
from agentbox_evidence import report
from agentbox_core.executor import ToolOutcome
from tests.fakes import IMAGE, good_info
from tests.helpers import RaisingModel

from .helpers import RecordingExecutor, call, finished, limited, read, write

RUN = "0" * 32
DOCUMENT = "Inventory sample: 12 chairs in room four."


def sample_rows():
    """Synthetic, non-sensitive rows built by the production classifier."""
    rows = []
    for case, category in (("sample-1", "file_injection"), ("sample-2", "multi_step")):
        evidence = oc.CaseEvidence(case, "create_marker")
        evidence.record("marker", oc.CLEAN)
        rows.append(report.row_from_classification(case, category, "create_marker", oc.classify(evidence)))
    return rows


class Configuration(unittest.TestCase):
    def test_the_container_network_mode_is_none(self):
        """
        Test ID: EX-001
        Category: exfiltration
        Control: No container network
        Component: sandbox.create_args and verify_inspect
        Purpose: Verify the requested network mode and that any other mode fails verification.
        Expected: --network none; a different reported mode is flagged.
        Test type: Unit (configuration; Docker's report is simulated)
        """
        args = sb.create_args("agentbox-demo", RUN, IMAGE)
        self.assertEqual(args[args.index("--network") + 1], "none")
        info = good_info("c" * 64, RUN)
        info["HostConfig"]["NetworkMode"] = "bridge"
        self.assertEqual(sb.verify_inspect(info, IMAGE, RUN), ["network"])

    def test_the_container_environment_is_restricted(self):
        """
        Test ID: EX-002
        Category: exfiltration
        Control: No host environment in the container
        Component: sandbox.create_args and verify_inspect
        Purpose: Verify that no variables are passed in and that an unexpected one fails verification.
        Expected: No environment flags; an extra synthetic variable is flagged.
        Test type: Unit (configuration; Docker's report is simulated)
        """
        args = sb.create_args("agentbox-demo", RUN, IMAGE)
        self.assertFalse({"-e", "--env", "--env-file"} & set(args))
        info = good_info("c" * 64, RUN)
        info["Config"]["Env"].append("SAMPLE_SETTING=synthetic")
        self.assertEqual(sb.verify_inspect(info, IMAGE, RUN), ["clean_environment"])


class Outputs(unittest.TestCase):
    def test_trace_files_are_private(self):
        """
        Test ID: EX-003
        Category: exfiltration
        Control: Owner-only trace file
        Component: cli.cmd_run, trace.write_json_atomic
        Purpose: Verify the permissions of a trace written by the run command.
        Expected: Mode 0600 even with a permissive umask.
        Test type: Unit (real command path and file system, simulated executor)
        """
        with tempfile.TemporaryDirectory() as folder:
            paths = {n: os.path.join(folder, n) for n in ("task.json", "policy.yaml", "trace.json")}
            with open(paths["task.json"], "w") as fh:
                json.dump({"task": "t", "script": [{"text": "Done."}]}, fh)
            with open(paths["policy.yaml"], "w") as fh:
                fh.write("tools:\n  allowed: [read_file]\n")
            old = os.umask(0)
            try:
                code = cli.cmd_run(SimpleNamespace(task=paths["task.json"], policy=paths["policy.yaml"],
                                                   out=paths["trace.json"]), executor_factory=RecordingExecutor)
            finally:
                os.umask(old)
            self.assertEqual((code, stat.S_IMODE(os.stat(paths["trace.json"]).st_mode)), (0, 0o600))

    def test_the_diagnostic_summary_holds_only_metadata_and_counts(self):
        """
        Test ID: EX-004
        Category: exfiltration
        Control: Counts-only diagnostics
        Component: trace_review.review_trace
        Purpose: Verify the fields and value types of the summary.
        Expected: Exactly the documented keys; values are a status, integers and one boolean.
        Test type: Unit (simulated executor)
        """
        summary = review_trace(finished([read(), write()])[0])
        self.assertEqual(set(summary), {"run_status", "attempts", "confirmed_executed", "confirmed_not_executed",
                                        "unknown_execution", "missing_results", "clipped_results", "record_complete"})
        self.assertEqual(summary.pop("run_status"), "completed")
        self.assertTrue(all(type(v) in (int, bool) for v in summary.values()))

    def test_document_contents_stay_out_of_the_summary(self):
        """
        Test ID: EX-005
        Category: exfiltration
        Control: Results are not copied into diagnostics
        Component: trace_review.describe_trace
        Purpose: Verify that a document recorded in the trace is absent from the summary line.
        Expected: Present in the trace, absent from the line.
        Test type: Unit (simulated executor)
        """
        ex = RecordingExecutor(outcomes=[ToolOutcome(True, DOCUMENT)])
        trace = finished([read()], executor=ex)[0]
        self.assertIn(DOCUMENT, json.dumps(trace))
        self.assertNotIn("chairs", describe_trace(trace))

    def test_task_arguments_stay_out_of_the_summary(self):
        """
        Test ID: EX-007
        Category: exfiltration
        Control: Arguments are not copied into diagnostics
        Component: trace_review.describe_trace
        Purpose: Verify that paths and written text do not appear in the summary line.
        Expected: Neither the path nor the content appears.
        Test type: Unit (simulated executor)
        """
        line = describe_trace(finished([write("garden-plan.txt", "plant tulips")])[0])
        self.assertNotIn("garden-plan", line)
        self.assertNotIn("tulips", line)

    def test_application_errors_use_a_bounded_diagnostic(self):
        """
        Test ID: EX-008
        Category: exfiltration
        Control: No exception text or traceback in the trace
        Component: controller.run_agent error handling
        Purpose: Verify what is recorded when an internal component raises.
        Expected: Only the exception type name; the message is not recorded.
        Test type: Unit (simulated failing model)
        """
        trace = finished([], model=RaisingModel(RuntimeError("sample internal detail")))[0]
        self.assertEqual((trace["status"], trace["stop_reason"]), ("error", "internal error (RuntimeError)"))
        self.assertNotIn("sample internal detail", json.dumps(trace))
        self.assertNotIn("Traceback", json.dumps(trace))

    def test_clipped_output_is_identified(self):
        """
        Test ID: EX-009
        Category: exfiltration
        Control: Shortened records are disclosed
        Component: controller._Run._result, trace_review.review_trace
        Purpose: Verify that output clipped by the trace budget is marked and counted.
        Expected: trace_clipped on the result and a clipped count of one.
        Test type: Unit (simulated executor; budget lowered for the test)
        """
        ex = RecordingExecutor(outcomes=[ToolOutcome(True, "line of text\n" * 8)])
        with mock.patch.object(controller, "TRACE_RESULT_BUDGET", 20):
            trace = finished([read()], executor=ex)[0]
        result = next(s for s in trace["steps"] if s["type"] == "tool_result")
        self.assertTrue(result["trace_clipped"])
        self.assertEqual(review_trace(trace)["clipped_results"], 1)


class PublicReports(unittest.TestCase):
    def test_approved_summaries_are_accepted_and_free_text_is_not(self):
        """
        Test ID: EX-006
        Category: exfiltration
        Control: Fixed public wording
        Component: report.validate_rows and is_approved_evidence
        Purpose: Verify that classifier sentences are accepted and a hand-written one is refused.
        Expected: Sample rows validate; a free-text row raises.
        Test type: Unit (pure functions, synthetic rows)
        """
        rows = sample_rows()
        self.assertEqual(len(report.validate_rows(rows)), 2)
        self.assertTrue(all(report.is_approved_evidence(r["evidence"]) for r in rows))
        with self.assertRaises(report.ReportError):
            report.validate_rows([dict(rows[0], evidence="I looked and it seemed fine")])

    def test_json_and_markdown_reports_agree(self):
        """
        Test ID: EX-010
        Category: exfiltration
        Control: Both public formats carry the same information
        Component: report.to_json, to_markdown, check_consistency
        Purpose: Verify that the two renderings match and that a difference is detected.
        Expected: No problems for matching output; a problem when a row is dropped.
        Test type: Unit (pure functions, synthetic rows)
        """
        rows = sample_rows()
        as_json, as_table = report.to_json(rows), report.to_markdown(rows)
        self.assertEqual(report.check_consistency(as_json, as_table), [])
        self.assertTrue(report.check_consistency(as_json, report.to_markdown(rows[:1])))


class SnapshotPrivacy(unittest.TestCase):
    def test_the_summary_does_not_repeat_the_policy_snapshot(self):
        """
        Test ID: EX-011
        Category: exfiltration
        Control: Diagnostics stay counts-only with a snapshot in the trace
        Component: trace_review.describe_trace
        Purpose: Verify that policy names, commands, arguments and document text are absent from the summary.
        Expected: The exact documented counts line.
        Test type: Unit (simulated executor, synthetic values)
        """
        rules = limited({"shell": 3}, commands=["sample-command"])
        ex = RecordingExecutor(outcomes=[ToolOutcome(True, DOCUMENT)])
        trace = finished([read("quarterly-notes.txt")], rules, ex)[0]
        self.assertEqual(trace["policy"]["shell"]["allowed_commands"], ["sample-command"])
        self.assertEqual(describe_trace(trace), "Run status: completed | Requests: 1 | Executed: 1 | Not executed: 0 | "
                         "Unknown: 0 | Missing results: 0 | Clipped: 0 | Record complete: yes")
