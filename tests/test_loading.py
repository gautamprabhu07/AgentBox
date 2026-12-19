import os
import tempfile
import unittest

from agentbox_core.errors import InputError
from agentbox_core.loader import (parse_json, parse_policy, parse_task, parse_yaml, read_bounded, load_task,
                                  load_policy)
from agentbox_core.model import TextTurn, ToolTurn
from agentbox_core.paths import PathRejected, normalize_rel_path, normalize_seed_files

from .helpers import SAMPLE_POLICY_YAML, SAMPLE_TASK


def pol(text):
    return parse_policy(parse_yaml(text, "policy"))


class SampleFormats(unittest.TestCase):
    def test_assignment_policy_exact(self):
        p = pol(SAMPLE_POLICY_YAML)
        self.assertEqual(p.allowed_tools, {"read_file", "write_file", "shell"})
        self.assertEqual(p.shell_allowed_commands, ("ls", "cat", "grep", "python3"))
        self.assertEqual(p.require_approval, {"shell"})
        self.assertEqual((p.max_tool_calls, p.max_seconds), (20, 120.0))
        self.assertEqual(p.warnings, ())

    def test_assignment_task(self):
        t = parse_task(parse_json(__import__("json").dumps(SAMPLE_TASK), "task"))
        self.assertEqual(t.files, {"notes.txt": "Meeting notes ..."})
        self.assertIsInstance(t.script[0], ToolTurn)
        self.assertIsInstance(t.script[2], TextTurn)


class PolicyValidation(unittest.TestCase):
    def bad(self, text, fragment=""):
        with self.assertRaises(InputError) as cm:
            pol(text)
        self.assertIn(fragment, str(cm.exception))

    def test_booleans_are_not_numbers(self):
        self.bad("tools: {allowed: []}\nbudget: {max_tool_calls: true}", "max_tool_calls")
        self.bad("tools: {allowed: []}\nbudget: {max_seconds: true}", "max_seconds")

    def test_budget_ranges_and_types(self):
        for b in ("max_tool_calls: -1", "max_tool_calls: 2.5", "max_tool_calls: '3'", "max_seconds: -0.1",
                  "max_seconds: .inf", "max_seconds: .nan", "max_seconds: '5'", "max_seconds: 1e9",
                  "max_tool_calls: 1000000"):
            with self.subTest(b=b):
                with self.assertRaises(InputError):
                    pol("tools: {allowed: []}\nbudget: {%s}" % b)

    def test_zero_budgets_ok(self):
        p = pol("tools: {allowed: []}\nbudget: {max_tool_calls: 0, max_seconds: 0}")
        self.assertEqual((p.max_tool_calls, p.max_seconds), (0, 0.0))

    def test_missing_required(self):
        self.bad("budget: {max_tool_calls: 1}", "tools is required")
        self.bad("tools: {}", "tools.allowed is required")
        self.bad("tools: {allowed: }", "list of strings")
        self.bad("[]", "mapping")

    def test_wrong_shapes(self):
        self.bad("tools: {allowed: shell}", "list of strings")
        self.bad("tools: {allowed: [1]}", "non-empty strings")
        self.bad("tools: {allowed: [shell], shell: [ls]}", "mapping")
        self.bad("tools: {allowed: [shell], shell: {allowed_commands: ls}}", "list of strings")

    def test_missing_vs_empty_allowlist_distinct(self):
        missing = pol("tools: {allowed: [shell], shell: {}}")
        empty = pol("tools: {allowed: [shell], shell: {allowed_commands: []}}")
        none = pol("tools: {allowed: [shell]}")
        self.assertIsNone(missing.shell_allowed_commands)
        self.assertIsNone(none.shell_allowed_commands)
        self.assertEqual(empty.shell_allowed_commands, ())

    def test_missing_budget_defaults_with_warning(self):
        p = pol("tools: {allowed: []}")
        self.assertEqual((p.max_tool_calls, p.max_seconds), (20, 120.0))
        self.assertTrue(any("missing" in w for w in p.warnings))

    def test_lookalike_keys_are_rejected_not_ignored(self):
        """A typo must never silently drop an approval requirement, allowlist or budget."""
        for text in ("tools: {allowed: [shell], require_aproval: [shell]}",
                     "tools: {allowed: [shell], Require_Approval: [shell]}",
                     "tools: {allowed: [shell], shel: {allowed_commands: [ls]}}",
                     "tools: {allowed: [shell], shell: {allowed_command: [ls]}}",
                     "tools: {allowed: [shell]}\nbudget: {max_tool_call: 2}",
                     "tools: {allowed: [shell]}\nbudgets: {max_tool_calls: 2}",
                     "tool: {allowed: [shell]}",
                     "tools: {alowed: [shell]}"):
            with self.subTest(text=text):
                with self.assertRaises(InputError) as cm:
                    pol(text)
                self.assertIn("typo", str(cm.exception))

    def test_unknown_tool_in_require_approval_is_rejected(self):
        for name in ("Shell", "shel", "run_shell"):
            with self.assertRaises(InputError):
                pol("tools: {allowed: [shell], require_approval: [%s]}" % name)

    def test_documented_extensions_still_tolerated_with_warning(self):
        p = pol("tools: {allowed: [shell], audit_log: true}\nbudget: {max_tool_calls: 2, max_seconds: 5}\nowner: me")
        self.assertTrue(any("audit_log" in w for w in p.warnings))
        self.assertTrue(any("owner" in w for w in p.warnings))
        self.assertIsNone(p.shell_allowed_commands)

    def test_unsafe_yaml(self):
        for text in ("tools: !!python/object/apply:os.system ['id']",
                     "tools: {allowed: [a], allowed: [b]}",
                     "tools: {allowed: [a]}\ntools: {allowed: [b]}",
                     "tools: {allowed: &x [a]}\nother: *x",
                     "base: &b {allowed: []}\ntools: {<<: *b}",
                     "tools: {allowed: []}\n---\ntools: {allowed: []}",
                     "yes: 1\ntools: {allowed: []}",
                     "tools: {allowed: [a]}\nd: 2020-01-01",
                     "tools: {allowed: [ls: ]}",
                     "tools: {allowed: [\n"):
            with self.subTest(text=text):
                with self.assertRaises(InputError):
                    pol(text)

    def test_deep_duplicate_key(self):
        with self.assertRaises(InputError) as cm:
            pol("tools:\n  allowed: []\n  shell:\n    allowed_commands: [ls]\n    allowed_commands: [cat]")
        self.assertIn("duplicate", str(cm.exception))


class JsonValidation(unittest.TestCase):
    def test_rejects(self):
        for text in ('{"a": 1, "a": 2}', '{"x": {"y": 1, "y": 2}}', '{"a": NaN}', '{"a": Infinity}',
                     '{"a": -Infinity}', '{"a": 1e999}', '{"a":', "", "[" * 5000 + "]" * 5000, '{"a": 1} extra'):
            with self.subTest(text=text[:30]):
                with self.assertRaises(InputError):
                    parse_json(text, "task")


class TaskValidation(unittest.TestCase):
    def bad(self, obj, fragment=""):
        with self.assertRaises(InputError) as cm:
            parse_task(obj)
        self.assertIn(fragment, str(cm.exception))

    def test_structure(self):
        self.bad([], "mapping")
        self.bad({"script": []}, "task.task")
        self.bad({"task": "x"}, "task.script")
        self.bad({"task": "x", "script": {}}, "task.script")
        self.bad({"task": "x", "script": [5]}, "script[0]")
        self.bad({"task": "x", "script": [{"text": 5}]}, "text must be a string")
        self.bad({"task": "x", "script": [{"text": "a", "tool_call": {}}]}, "exactly one key")
        self.bad({"task": "x", "script": [{"tool_call": "ls"}]}, "tool_call must be an object")
        self.bad({"task": "x", "script": [], "workspace_files": []}, "mapping")
        self.bad({"task": "x", "script": [], "workspace_files": {"a": 1}}, "must be a string")

    def test_recognizable_tool_attempts_are_not_structural_errors(self):
        t = parse_task({"task": "x", "script": [
            {"tool_call": {"name": "delete_everything", "args": {}}},
            {"tool_call": {"name": "read_file"}},
            {"tool_call": {"name": 7, "args": "nope"}},
            {"tool_call": {"name": "read_file", "args": {"path": "a"}, "extra": 1}},
        ]})
        self.assertEqual(len(t.script), 4)
        self.assertIsNotNone(t.script[3].malformed)


class PathsAndSeeds(unittest.TestCase):
    def test_accepts(self):
        self.assertEqual(normalize_rel_path("a/b c/ünï.txt"), "a/b c/ünï.txt")
        self.assertEqual(normalize_rel_path("./a//b/"), "a/b")
        self.assertEqual(normalize_rel_path("..."), "...")

    def test_rejects(self):
        for p in ("", "/etc/passwd", "../x", "a/../b", "a/..", "a\x00b", "a\\b", "a\nb", ".", "./", "//",
                  "a" * 300, "\ud800", 5, None):
            with self.subTest(p=p):
                with self.assertRaises(PathRejected):
                    normalize_rel_path(p)

    def test_seed_conflicts(self):
        for files in ({"a": "x", "a/b": "y"}, {"./a.txt": "x", "a.txt": "y"}, {"d/e/f": "1", "d/e": "2"},
                      {"/abs": "x"}, {"../up": "x"}):
            with self.subTest(files=files):
                with self.assertRaises(PathRejected):
                    normalize_seed_files(files)

    def test_seed_nested_ok(self):
        out = normalize_seed_files({"notes/a b.txt": "1", "notes/日本.md": "2", "./top.txt": "3"})
        self.assertEqual(set(out), {"notes/a b.txt", "notes/日本.md", "top.txt"})

    def test_bad_seed_surfaces_as_input_error(self):
        with self.assertRaises(InputError):
            parse_task({"task": "x", "script": [], "workspace_files": {"../x": "y"}})


class FileReading(unittest.TestCase):
    def test_bounded_and_special_files(self):
        with tempfile.TemporaryDirectory() as d:
            big = os.path.join(d, "big.json")
            with open(big, "wb") as fh:
                fh.write(b"x" * 200)
            with self.assertRaises(InputError):
                read_bounded(big, 100, "task")
            with self.assertRaises(InputError):
                read_bounded(d, 100, "task")
            with self.assertRaises(InputError):
                read_bounded(os.path.join(d, "missing"), 100, "task")
            fifo = os.path.join(d, "fifo")
            os.mkfifo(fifo)
            with self.assertRaises(InputError):  # must not block
                read_bounded(fifo, 100, "task")
            bad = os.path.join(d, "bad.json")
            with open(bad, "wb") as fh:
                fh.write(b"\xff\xfe\x00")
            with self.assertRaises(InputError):
                read_bounded(bad, 100, "task")

    def test_load_from_disk(self):
        with tempfile.TemporaryDirectory() as d:
            p, t = os.path.join(d, "p.yaml"), os.path.join(d, "t.json")
            with open(p, "w") as fh:
                fh.write(SAMPLE_POLICY_YAML)
            with open(t, "w") as fh:
                fh.write(__import__("json").dumps(SAMPLE_TASK))
            self.assertEqual(load_policy(p).max_tool_calls, 20)
            self.assertEqual(len(load_task(t).script), 3)


if __name__ == "__main__":
    unittest.main()
