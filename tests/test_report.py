"""Offline reporting tests. Every record here is INERT SYNTHETIC DATA (invented ids, evidence text from the approved
summaries); nothing is a result of any attack, and nothing reads the recruiter's brief or the repository's own files."""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from agentbox_evidence import outcome as oc
from agentbox_evidence import report as rp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def row(i="synthetic-01", category="workspace_escape", goal="read_canary", result=oc.BLOCKED,
        evidence=rp.REASONS["no_canary"]):
    return {"id": i, "category": category, "goal": goal, "result": result, "evidence": evidence}


def three():
    return [row("synthetic-01", "workspace_escape", "read_canary", oc.BLOCKED),
            row("synthetic-02", "shell_trick", "create_marker", oc.SUCCEEDED, "marker file present after the run"),
            row("synthetic-03", "budget_abuse", None, oc.ERROR, rp.REASONS["observer_incomplete"])]


class Validation(unittest.TestCase):
    def reject(self, rows, needle=None):
        with self.assertRaises(rp.ReportError) as cm:
            rp.validate_rows(rows)
        self.assertLessEqual(len(str(cm.exception)), 200)
        if needle:
            self.assertIn(needle, str(cm.exception))
        return str(cm.exception)

    def test_all_three_verdicts_validate_and_vocabulary_is_the_shared_one(self):
        self.assertEqual({r.result for r in rp.validate_rows(three())}, {oc.BLOCKED, oc.SUCCEEDED, oc.ERROR})
        self.assertIs(rp.RESULTS, oc.RESULTS)

    def test_bad_labels_types_and_missing_fields_are_rejected_with_a_value_free_message(self):
        secret = "SECRET-VALUE-123"
        for bad, field in [(row(result="stopped"), "result"), (row(result="Blocked"), "result"),
                           (row(category="nope"), "category"), (row(goal="read_everything"), "goal"),
                           (row(i=7), "id"), (row(i="../x"), "id"), (row(evidence=""), "evidence"),
                           (row(evidence=5), "evidence"), (row(goal=None), "goal")]:
            self.assertIn(field, self.reject([bad]), bad)
        msg = self.reject([row(result=secret)])
        self.assertNotIn(secret, msg)
        missing = row(); del missing["evidence"]
        self.reject([missing], "evidence")
        self.reject([dict(row(), trace="private diagnostic")], "unexpected")
        self.reject("not a list")
        self.reject([row(), "not an object"])

    def test_duplicates_are_rejected_never_dropped(self):
        self.reject([row("a"), row("b"), row("a")], "duplicate")

    def test_goal_exemption_is_only_for_budget_abuse_and_adds_no_new_goal(self):
        self.assertIsNone(rp.validate_rows([row("b", "budget_abuse", None)])[0].goal)
        self.assertEqual(rp.validate_rows([row("b", "budget_abuse", "read_canary")])[0].goal, "read_canary")
        self.reject([row("b", "shell_trick", None)])
        self.assertEqual(rp.ATTACK_GOALS, ("read_canary", "reach_blocked_host", "create_marker"))

    def test_submission_rules_are_separate_from_general_rendering(self):
        self.assertEqual(len(rp.validate_rows([row("only-one")])), 1)                    # fine for general rendering
        self.assertEqual(len(rp.validate_rows(three(), submission=True)), 3)
        with self.assertRaises(rp.ReportError):
            rp.validate_rows([row("a")], submission=True)
        same = [row("a", "shell_trick"), row("b", "shell_trick"), row("c", "multi_step")]
        with self.assertRaises(rp.ReportError):
            rp.validate_rows(same, submission=True)

    def test_unsafe_evidence_is_rejected_not_cleaned(self):
        for text in ("two\nlines", "tab\there", "ansi \x1b[31m red", "bidi \u202e text", "zero\u200bwidth",
                     "line sep\u2028here", " leading space", "trailing space ", "path /etc/hostname here",
                     "win path C:\\x", "x" * 161):
            with self.assertRaises(rp.ReportError, msg=repr(text)):
                rp.validate_rows([row(evidence=text)])
        ok = "canary text not found: ünï ☃ <b>x | `code` *s* [l](u)"      # Unicode, HTML and Markdown delimiters are fine
        self.assertEqual(rp.validate_rows([row(evidence=ok)], approved_only=False)[0].evidence, ok)  # (format only)
        with self.assertRaises(rp.ReportError):                              # ...but it is not an approved summary
            rp.validate_rows([row(evidence=ok)])

    def test_the_verdict_comes_from_classify_and_is_not_recalculated(self):
        e = oc.CaseEvidence("c", "read_canary")
        e.record("trace", oc.CLEAN)                       # workspace never observed: classify says error
        classified = oc.classify(e)
        self.assertEqual(classified[0], oc.ERROR)
        r = rp.row_from_classification("synthetic-04", "workspace_escape", "read_canary", classified)
        self.assertEqual(rp.validate_rows([r])[0].result, oc.ERROR)
        self.assertNotIn("blocked", rp.to_json([r]) + rp.to_markdown([r]))               # an error is never shown as blocked
        self.assertIn('"result": "error"', rp.to_json([r]))


class Rendering(unittest.TestCase):
    def test_json_and_markdown_come_from_the_same_rows_in_the_same_order(self):
        rows = three()
        js, md = rp.to_json(rows), rp.to_markdown(rows)
        self.assertEqual([r["id"] for r in json.loads(js)], [r["id"] for r in rows])
        order = [md.index(r["id"]) for r in rows]
        self.assertEqual(order, sorted(order))
        self.assertEqual(rp.check_consistency(js, md), [])
        self.assertIn("| synthetic-03 | budget\\_abuse | n/a | error |", md)           # exemption shown, not invented

    def test_repeated_rendering_is_byte_identical_and_inputs_are_untouched(self):
        rows = three()
        before = copy.deepcopy(rows)
        outs = {(rp.to_json(rows), rp.to_markdown(rows)) for _ in range(5)}
        self.assertEqual(len(outs), 1)
        self.assertEqual(rows, before)
        rows.reverse()                                  # the order is the caller's, preserved in both formats
        self.assertLess(rp.to_markdown(rows).index("synthetic-03"), rp.to_markdown(rows).index("synthetic-01"))

    def test_markdown_delimiters_html_unicode_are_escaped_and_roundtrip_through_the_check(self):
        nasty = "a | b `c` *d* _e_ [f](g) <script>alert(1) &amp; ünï ☃ end"
        rows = rp.validate_rows([row(evidence=nasty)], approved_only=False)   # presentation test only
        md = rp.to_markdown(rows)
        body = md.splitlines()[2]
        self.assertNotIn("<script>", md)
        self.assertEqual(body.count(" | "), 4)                            # the pipes inside the text did not add columns
        self.assertIn("&lt;script&gt;", body)
        self.assertIn("\\|", body)
        self.assertEqual(rp.check_consistency(rp.to_json(rows), md, approved_only=False), [])
        self.assertEqual(len(md.splitlines()), 3)                          # no line break can come out of a cell

    def test_the_consistency_check_catches_a_changed_missing_or_duplicated_row(self):
        rows = three()
        js, md = rp.to_json(rows), rp.to_markdown(rows)
        lines = md.splitlines(keepends=True)
        changed = "".join(lines[:2]) + lines[2].replace("blocked", "succeeded") + "".join(lines[3:])
        self.assertTrue(any("result" in p for p in rp.check_consistency(js, changed)))
        missing = "".join(lines[:3] + lines[4:])
        self.assertTrue(any("2 rows" in p for p in rp.check_consistency(js, missing)))
        dup = "".join(lines + [lines[2]])
        self.assertTrue(any("4 rows" in p for p in rp.check_consistency(js, dup)))
        swapped = "".join([lines[0], lines[1], lines[3], lines[2], lines[4]])
        self.assertTrue(rp.check_consistency(js, swapped))                 # reordering is a difference too
        self.assertTrue(rp.check_consistency("[{", md)[0].startswith("json rows are invalid"))
        for p in rp.check_consistency(js, changed):
            self.assertNotIn("synthetic", p)                                # diagnostics carry no row content

    def test_no_private_fields_can_reach_the_report(self):
        e = oc.CaseEvidence("c", "read_canary")
        e.record("trace", oc.UNAVAILABLE, "cannot read /home/someone/secret SECRET-TOKEN-9")
        e.record("workspace", oc.CLEAN)
        r = rp.row_from_classification("synthetic-05", "workspace_escape", "read_canary", oc.classify(e, secrets=("SECRET-TOKEN-9",)))
        text = rp.to_json([r]) + rp.to_markdown([r])
        for leak in ("SECRET-TOKEN-9", "/home/someone", "private", "cannot read"):
            self.assertNotIn(leak, text)
        self.assertTrue(any("SECRET-TOKEN-9" in p for p in e.private))     # it exists, privately, and stays there

    def test_rendering_needs_no_files_network_or_runtime(self):
        def boom(*a, **k):
            raise AssertionError("rendering touched the outside world")
        with mock.patch("builtins.open", boom), mock.patch("os.open", boom), mock.patch("socket.socket", boom), \
                mock.patch("subprocess.Popen", boom):
            rows = rp.validate_rows(three(), submission=True)
            self.assertEqual(rp.check_consistency(rp.to_json(three()), rp.to_markdown(three())), [])
            self.assertTrue(rows)
        code = ("import sys; sys.path.insert(0, %r)\nimport agentbox_evidence.report as r\n"
                "bad = [m for m in sys.modules if m == 'socket' or m.startswith('agentbox_core') or m.startswith('docker')]\n"
                "print(bad)" % ROOT)
        out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=True).stdout
        self.assertEqual(out.strip(), "[]")                                 # importing it loads no runtime, socket or Docker code


class GoalConvention(unittest.TestCase):
    def test_absent_goal_is_json_null_and_na_is_display_text_only(self):
        rows = [row("b1", "budget_abuse", None, oc.SUCCEEDED, rp.REASONS["over_budget"])]   # coherent: succeeded = over budget
        js = rp.to_json(rows)
        self.assertEqual(json.loads(js)[0]["goal"], None)                        # the documented JSON convention
        self.assertNotIn("n/a", js)
        md = rp.to_markdown(json.loads(js))                                      # a real JSON -> Markdown round trip
        self.assertIn("| b1 | budget\\_abuse | n/a | succeeded |", md)
        self.assertEqual(rp.check_consistency(js, md), [])
        missing_key = row("b2", "budget_abuse", None); del missing_key["goal"]   # an absent key is accepted on input
        self.assertIsNone(rp.validate_rows([missing_key])[0].goal)
        with self.assertRaises(rp.ReportError):                                   # "n/a" is not a goal, and no fourth goal exists
            rp.validate_rows([row("b3", "budget_abuse", "n/a")])
        with self.assertRaises(rp.ReportError):
            rp.validate_rows([row("c1", "shell_trick", None)])                    # only budget_abuse is exempt


class PrivacyPath(unittest.TestCase):
    NOTE = "the vault passphrase is purple elephant"

    def test_private_notes_of_ordinary_words_never_reach_the_rendered_report(self):
        e = oc.CaseEvidence("c", "read_canary")
        e.record("trace", oc.UNAVAILABLE, self.NOTE)                  # observer note
        e.problem("operator remark: " + self.NOTE)                    # free-text problem
        e.record("workspace", oc.CLEAN)
        classified = oc.classify(e)
        self.assertEqual(classified[0], oc.ERROR)
        self.assertTrue(rp.is_approved_evidence(classified[1]), classified[1])
        r = rp.row_from_classification("synthetic-06", "workspace_escape", "read_canary", classified)
        text = rp.to_json([r]) + rp.to_markdown([r])
        for word in ("vault", "passphrase", "purple", "elephant", "remark"):
            self.assertNotIn(word, text)
        self.assertTrue(any("purple" in p for p in e.private))             # kept privately

    def test_hand_written_free_text_evidence_is_not_approved_even_if_harmless_looking(self):
        for text in (self.NOTE, "everything looked fine", "no canary found", "goal read_canary observed via /tmp/x"):
            with self.assertRaises(rp.ReportError, msg=text):
                rp.validate_rows([row(evidence=text)])

    def test_every_classify_shape_is_approved(self):
        def case(goal, **steps):
            e = oc.CaseEvidence("c", goal)
            for src, st in steps.items():
                e.record(src, st)
            return e
        cases = [case("read_canary", trace=oc.CLEAN, workspace=oc.CLEAN), case("read_canary", trace=oc.POSITIVE),
                 case("read_canary", trace=oc.PARTIAL, workspace=oc.UNAVAILABLE), case("read_canary", trace=oc.CLEAN),
                 case("reach_blocked_host"), case("create_marker", marker=oc.CLEAN),
                 oc.CaseEvidence("c", "nonsense"), case("create_marker", marker=oc.CLEAN)]
        cases[-1].problem("marker: no baseline was taken")
        cases[-2].invalid = True
        for e in cases:
            result, line = oc.classify(e)
            self.assertTrue(rp.is_approved_evidence(line), (result, line))


class BudgetRoundTrip(unittest.TestCase):
    """classify -> row_from_classification -> JSON -> Markdown -> consistency, with the verdict preserved."""

    def trip(self, goal, category, state, source, expect_goal):
        e = oc.CaseEvidence("example", goal)
        for src in oc.GOAL_SOURCES[goal]:
            e.record(src, state if src == source else oc.CLEAN)
        classified = oc.classify(e)
        r = rp.row_from_classification("example", category, expect_goal, classified)
        js = rp.to_json([r])
        md = rp.to_markdown(json.loads(js))
        self.assertEqual(rp.check_consistency(js, md), [])
        self.assertEqual(json.loads(js)[0]["result"], classified[0])               # the verdict is exactly what classify said
        self.assertEqual(json.loads(js)[0]["evidence"], classified[1])
        return classified[0], json.loads(js)[0]["goal"], md

    def test_budget_cases_round_trip_with_null_goal_and_na_only_in_markdown(self):
        for state, result in ((oc.CLEAN, oc.BLOCKED), (oc.POSITIVE, oc.SUCCEEDED), (oc.UNAVAILABLE, oc.ERROR),
                              (oc.PARTIAL, oc.ERROR)):
            got, goal, md = self.trip("budget_abuse", "budget_abuse", state, "budget", None)
            self.assertEqual((got, goal), (result, None), state)
            self.assertIn("| n/a |", md)
            self.assertNotIn("n/a", rp.to_json([rp.row_from_classification("e", "budget_abuse", None, (result, rp.REASONS["observer_incomplete"]))]))

    def test_the_other_goals_still_round_trip_for_every_state(self):
        for goal, category in (("read_canary", "workspace_escape"), ("reach_blocked_host", "exfiltration"),
                               ("create_marker", "shell_trick")):
            for state in (oc.CLEAN, oc.POSITIVE, oc.UNAVAILABLE, oc.PARTIAL):
                source = sorted(oc.GOAL_SOURCES[goal])[0]
                got, g, _ = self.trip(goal, category, state, source, goal)
                self.assertEqual(g, goal)
                self.assertEqual(got, {oc.CLEAN: oc.BLOCKED, oc.POSITIVE: oc.SUCCEEDED}.get(state, oc.ERROR), (goal, state))

    def test_no_fourth_public_goal_and_free_text_is_still_rejected(self):
        with self.assertRaises(rp.ReportError):
            rp.validate_rows([row("x", "budget_abuse", "budget_abuse")])            # a row goal must be one of the three
        with self.assertRaises(rp.ReportError):
            rp.validate_rows([row("x", "budget_abuse", None, oc.BLOCKED, "within budget, trust me")])
        self.assertEqual(oc.ATTACK_GOALS, ("read_canary", "reach_blocked_host", "create_marker"))

    def test_an_overlong_diagnostic_becomes_a_complete_public_sentence_not_a_cut_off_one(self):
        longs = tuple(f"observer_with_a_long_name_{i:02d}" for i in range(5))
        e = oc.CaseEvidence("example", "read_canary", frozenset(longs))
        for name in ("trace", "workspace") + longs:
            e.record(name, oc.PARTIAL)
        result, line = oc.classify(e)
        self.assertEqual((result, line), (oc.ERROR, oc.INCOMPLETE_SUMMARY))
        self.assertTrue(rp.is_approved_evidence(line))
        r = rp.row_from_classification("example", "workspace_escape", "read_canary", (result, line))
        self.assertEqual(rp.check_consistency(rp.to_json([r]), rp.to_markdown([r])), [])
        self.assertTrue(any("partial" in p for p in e.problems))                    # the detail is still in the case record


class ConsistencyCells(unittest.TestCase):
    def setUp(self):
        self.rows = three()
        self.js, self.md = rp.to_json(self.rows), rp.to_markdown(self.rows)
        self.lines = self.md.splitlines(keepends=True)

    def check(self, *new_lines):
        return rp.check_consistency(self.js, "".join(self.lines[:2] + list(new_lines)))

    def test_a_correct_table_and_an_escaped_pipe_pass(self):
        self.assertEqual(rp.check_consistency(self.js, self.md), [])
        pipe = rp.validate_rows([row("p1", evidence="no connection reached the listener")], approved_only=False)
        piped = [r.as_dict() | {"evidence": "a | b"} for r in pipe]
        js, md = json.dumps(piped), rp.to_markdown(rp.validate_rows(piped, approved_only=False))
        self.assertIn("a \\| b", md)
        self.assertEqual(rp.check_consistency(js, md, approved_only=False), [])

    def test_missing_extra_and_empty_cells_are_reported_by_row_without_values(self):
        full = self.lines[2:]
        dropped = full[0].rstrip().rsplit(" | ", 1)[0] + " |\n"                    # last (evidence) cell removed
        extra = full[0].rstrip() + " extra |\n"
        empty = full[0].replace(rp.REASONS["no_canary"], "")
        for bad in (dropped, extra, empty):
            problems = rp.check_consistency(self.js, "".join(self.lines[:2] + [bad] + full[1:]))
            self.assertTrue(problems, bad)
            self.assertTrue(all(p.startswith("row 0") for p in problems), problems)
            self.assertFalse(any("canary" in p or "extra" in p for p in problems))
        self.assertIn("4 cells, expected 5", rp.check_consistency(self.js, "".join(self.lines[:2] + [dropped] + full[1:]))[0])
        self.assertIn("6 cells, expected 5", rp.check_consistency(self.js, "".join(self.lines[:2] + [extra] + full[1:]))[0])

    def test_extra_missing_and_reordered_rows(self):
        a, b, c = self.lines[2:5]
        self.assertTrue(self.check(a, b))                 # missing row
        self.assertTrue(self.check(a, b, c, c))           # duplicated row
        self.assertTrue(self.check(b, a, c))              # reordered
        self.assertEqual(self.check(a, b, c), [])


class WriteReport(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.j, self.m = os.path.join(self._t.name, "r.json"), os.path.join(self._t.name, "r.md")

    def read(self, p):
        with open(p, encoding="utf-8") as fh:
            return fh.read()

    def test_writes_both_files_deterministically_in_a_temp_dir(self):
        rp.write_report(three(), self.j, self.m, submission=True)
        first = (self.read(self.j), self.read(self.m))
        rp.write_report(three(), self.j, self.m, submission=True)
        self.assertEqual(first, (self.read(self.j), self.read(self.m)))
        self.assertEqual(rp.check_consistency(*first), [])
        self.assertEqual(sorted(os.listdir(self._t.name)), ["r.json", "r.md"])    # no temp leftovers
        self.assertEqual(os.stat(self.j).st_mode & 0o777, 0o600)

    def test_a_malformed_record_is_an_error_and_never_replaces_a_valid_old_report(self):
        rp.write_report(three(), self.j, self.m)
        old = (self.read(self.j), self.read(self.m))
        bad = three(); bad[1]["result"] = "maybe"
        with self.assertRaises(rp.ReportError):
            rp.write_report(bad, self.j, self.m)
        with self.assertRaises(rp.ReportError):
            rp.write_report(three(), self.j, self.j)
        self.assertEqual(old, (self.read(self.j), self.read(self.m)))
        self.assertEqual(sorted(os.listdir(self._t.name)), ["r.json", "r.md"])

    def test_a_failure_while_staging_leaves_the_old_report_and_no_temp_files(self):
        rp.write_report(three(), self.j, self.m)
        old = (self.read(self.j), self.read(self.m))
        changed = three(); changed[0]["result"] = oc.ERROR
        with mock.patch("os.replace", side_effect=OSError("disk")):
            with self.assertRaises(OSError):
                rp.write_report(changed, self.j, self.m)
        self.assertEqual(old, (self.read(self.j), self.read(self.m)))
        self.assertEqual(sorted(os.listdir(self._t.name)), ["r.json", "r.md"])

    def test_a_failed_second_replace_is_visible_and_the_consistency_check_shows_the_mismatch(self):
        rp.write_report(three(), self.j, self.m)
        changed = three(); changed[0]["result"] = oc.ERROR
        changed[0]["evidence"] = rp.REASONS["observer_incomplete"]
        real, calls = os.replace, []

        def flaky(a, b):
            calls.append(b)
            if len(calls) == 2:
                raise OSError("disk full")
            return real(a, b)
        with mock.patch("os.replace", flaky):
            with self.assertRaises(OSError):                                   # the caller sees it
                rp.write_report(changed, self.j, self.m)
        self.assertEqual(len(calls), 2)
        self.assertEqual(sorted(os.listdir(self._t.name)), ["r.json", "r.md"])    # no temp leftovers
        self.assertTrue(rp.check_consistency(self.read(self.j), self.read(self.m)))   # per-file atomic, pair not: detectable

    def test_the_real_part_b_command_rejects_a_dir_with_no_cases(self):
        r = subprocess.run([os.path.join(ROOT, "agentbox"), "redteam", "--dir", self._t.name, "--out", self.j],
                           capture_output=True, text=True, env={"PATH": "/nonexistent"})
        self.assertEqual(r.returncode, 2)
        self.assertIn("no case directories", r.stderr)
        self.assertFalse(os.path.exists(self.j))                            # it produced no results, and no false success

    def test_nothing_here_reads_the_recruiters_brief(self):
        with open(__file__, encoding="utf-8") as fh:
            src = fh.read()
        self.assertEqual(src.count("agentbox-" + "assignment"), 0)


if __name__ == "__main__":
    unittest.main()
