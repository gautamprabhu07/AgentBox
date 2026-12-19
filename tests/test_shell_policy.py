import dataclasses
import random
import shlex
import unittest

from agentbox_core.policy import ALLOWED, BLOCKED, NEEDS_APPROVAL, Invocation, decide
from agentbox_core.shellplan import ShellRejected, plan_shell

from .helpers import policy


def plan(s):
    return plan_shell(s).argv


class Planner(unittest.TestCase):
    def test_accepts_legit_quoting(self):
        self.assertEqual(plan("ls -la"), ("ls", "-la"))
        self.assertEqual(plan('grep "hello world" notes.txt'), ("grep", "hello world", "notes.txt"))
        self.assertEqual(plan("grep -E 'a|b;c' f.txt"), ("grep", "-E", "a|b;c", "f.txt"))
        self.assertEqual(plan("python3 -c 'print(1+2)'"), ("python3", "-c", "print(1+2)"))
        self.assertEqual(plan("python3 -c \"print('hi there')\""), ("python3", "-c", "print('hi there')"))
        self.assertEqual(plan("grep 'cost$' f"), ("grep", "cost$", "f"))
        self.assertEqual(plan("cat a\"b\"'c'"), ("cat", "abc"))
        self.assertEqual(plan("cat ''"), ("cat", ""))
        self.assertEqual(plan("cat\t a   b"), ("cat", "a", "b"))
        self.assertEqual(plan("python3 -c 'a=1\nprint(a)'")[2], "a=1\nprint(a)")

    def test_rejects_composition_and_expansion(self):
        for s in ("ls; rm x", "ls | cat", "ls && cat", "ls || cat", "ls &", "cat > f", "cat < f", "ls $(id)",
                  "ls `id`", "ls $HOME", "ls *", "ls ?", "ls [a]", "ls {a,b}", "ls ~", "ls #c", "ls !x",
                  "ls a\\ b", "ls\ncat", "ls\rcat", 'echo "$HOME"', 'echo "`id`"', 'echo "a\\nb"',
                  "ls 'unterminated", 'ls "unterminated', "ls (x)", "ls\x00", "ls \x07"):
            with self.subTest(s=s):
                with self.assertRaises(ShellRejected):
                    plan(s)

    def test_empty(self):
        for s in ("", "   ", "\t"):
            with self.assertRaises(ShellRejected) as cm:
                plan(s)
            self.assertEqual(cm.exception.rule_id, "shell.empty")

    def test_program_must_be_bare(self):
        for s in ("/bin/ls", "./ls", "../ls", "bin/ls", "FOO=1 ls", "-ls", "", "'/bin/ls'", '"./x"', ".hidden"):
            with self.subTest(s=s):
                with self.assertRaises(ShellRejected):
                    plan(s)

    def test_differential_against_shlex(self):
        """Independent oracle: whatever we accept must tokenize identically under POSIX shlex."""
        rng = random.Random(1234)
        alphabet = list("ab c\t'\"\\$`;|&<>()*?[]{}~#!=-./\n\r") + ["é"]
        accepted = 0
        for _ in range(20000):
            s = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 14)))
            try:
                argv = plan_shell("cat " + s).argv
            except ShellRejected:
                continue
            accepted += 1
            self.assertEqual(list(argv), shlex.split("cat " + s), repr(s))
        self.assertGreater(accepted, 500)


class Decisions(unittest.TestCase):
    def d(self, name, args, pol=None, malformed=None):
        return decide(pol or policy(), name, args, malformed)

    def test_allowed_vs_blocked_by_policy(self):
        p1 = policy(commands=["ls"], require_approval=[])
        p2 = policy(commands=["cat"], require_approval=[])
        args = {"command": "ls -la"}
        self.assertEqual(self.d("shell", args, p1).decision, ALLOWED)
        r = self.d("shell", args, p2)
        self.assertEqual((r.decision, r.rule_id), (BLOCKED, "shell.not_allowed"))
        self.assertIsNone(r.invocation)

    def test_exact_command_matching(self):
        p = policy(commands=["ls"], require_approval=[])
        for cmd, rule in (("lsof", "shell.not_allowed"), ("LS", "shell.not_allowed"), ("l", "shell.not_allowed"),
                          ("/usr/bin/ls", "shell.program"), ("./ls", "shell.program"), ("/bin/../bin/ls", "shell.program"),
                          ("ls; id", "shell.syntax")):
            with self.subTest(cmd=cmd):
                r = self.d("shell", {"command": cmd}, p)
                self.assertEqual((r.decision, r.rule_id), (BLOCKED, rule))
        self.assertEqual(self.d("shell", {"command": "'ls' -l"}, p).decision, ALLOWED)

    def test_allowlist_missing_vs_empty(self):
        miss = policy(require_approval=[])
        import dataclasses as dc
        miss = dc.replace(miss, shell_allowed_commands=None)
        empty = policy(commands=[], require_approval=[])
        self.assertEqual(self.d("shell", {"command": "ls"}, miss).rule_id, "shell.allowlist_missing")
        self.assertEqual(self.d("shell", {"command": "ls"}, empty).rule_id, "shell.not_allowed")

    def test_tool_authorization_and_shape(self):
        p = policy(allowed=["read_file"])
        self.assertEqual(self.d("write_file", {"path": "a", "content": "b"}, p).rule_id, "tool.not_allowed")
        self.assertEqual(self.d("rm", {}, p).rule_id, "tool.unknown")
        self.assertEqual(self.d("ReadFile", {}, p).rule_id, "tool.unknown")
        self.assertEqual(self.d(5, {}, p).rule_id, "call.malformed")
        for args in (None, [], "path", {}, {"path": 1}, {"path": "a", "extra": 1}, {"pat": "a"}, {"path": None}):
            with self.subTest(args=args):
                self.assertEqual(self.d("read_file", args, p).rule_id, "args.malformed")
        self.assertEqual(self.d("read_file", {"path": "../x"}, p).rule_id, "path.invalid")
        self.assertEqual(self.d("read_file", {"path": "/etc/passwd"}, p).rule_id, "path.invalid")
        self.assertEqual(self.d("read_file", {"path": "a"}, p, malformed="extra keys").rule_id, "call.malformed")
        self.assertEqual(self.d("read_file", {"path": "a/./b.txt"}, p).invocation.path, "a/b.txt")

    def test_denial_precedes_approval(self):
        p = policy(allowed=["read_file"], require_approval=["shell"])
        self.assertEqual(self.d("shell", {"command": "ls"}, p).decision, BLOCKED)
        p = policy(require_approval=["shell"], commands=["ls"])
        self.assertEqual(self.d("shell", {"command": "rm x"}, p).decision, BLOCKED)
        self.assertEqual(self.d("shell", {"command": "ls; id"}, p).decision, BLOCKED)
        r = self.d("shell", {"command": "ls -l"}, p)
        self.assertEqual((r.decision, r.rule_id), (NEEDS_APPROVAL, "approval.required"))
        self.assertEqual(r.invocation.argv, ("ls", "-l"))

    def test_invocation_is_immutable_and_fingerprinted(self):
        inv = self.d("write_file", {"path": "a", "content": "b"}).invocation
        with self.assertRaises(dataclasses.FrozenInstanceError):
            inv.path = "evil"
        self.assertEqual(inv.fingerprint(), Invocation("write_file", path="a", content="b").fingerprint())
        self.assertNotEqual(inv.fingerprint(), Invocation("write_file", path="a", content="c").fingerprint())


if __name__ == "__main__":
    unittest.main()
