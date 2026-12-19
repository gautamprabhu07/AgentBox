"""REAL pseudo-terminal tests of the production TerminalApprover (no Docker, no simulation).

    python3 -I -W error::ResourceWarning -m unittest discover -s tests_pty -t . -v
"""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest

from tests_pty.harness import ROOT, PtySession

DRIVER = os.path.join(ROOT, "tests_pty", "driver.py")
PY = "/usr/bin/python3"


class PtyCase(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.out = os.path.join(self._t.name, "result.json")
        self.sessions = []
        self.addCleanup(lambda: [s.close() for s in self.sessions])

    def session(self, scenario, arg="", **kw):
        argv = [PY, "-I", DRIVER, scenario, self.out] + ([arg] if arg else [])
        s = PtySession(argv, **kw)
        self.sessions.append(s)
        return s

    def result(self):
        with open(self.out) as fh:
            return json.load(fh)


class Answers(PtyCase):
    def test_exact_code_approves_and_the_prompt_is_complete(self):
        s = self.session("single")
        code = s.next_prompt(1)
        for needle in ("call #1", "tool  shell", 'arg[0]  "ls"', "time left", f"yes {code}", "n  |  stop the whole run: q"):
            self.assertIn(needle, s.buf)
        s.send(f"yes {code}\n")
        self.assertEqual(s.wait_exit(20), 0)
        r = self.result()
        self.assertEqual(r["outcomes"], ["approved"])
        self.assertTrue(r["termios_unchanged"])  # no terminal attribute was ever changed
        self.assertIn("(approved)", s.buf)

    def test_every_non_matching_answer_denies_and_only_the_exact_one_approves(self):
        s = self.session("sequence", "9")
        answers = ["\n", "yes\n", "yes WRONG\n", "y {code}\n", "n\n", "x" * 600 + "\n", None, "yes {code}", "q\n"]
        expected = ["declined", "declined", "declined", "approved", "declined", "declined", "eof", "declined", "cancelled"]
        for i, ans in enumerate(answers, 1):
            code = s.next_prompt(i)
            if ans is None:
                s.send(b"\x04")                     # Ctrl-D on an empty line: end of input
            elif ans == "yes {code}":
                s.send(f"yes {code}".encode())     # Ctrl-D in the middle of a line: incomplete, must not approve
                s.send(b"\x04")
            else:
                s.send(ans.format(code=code))
        self.assertEqual(s.wait_exit(30), 0)
        r = self.result()
        self.assertEqual(r["outcomes"], expected)
        self.assertEqual(r["details"][6], "end of input")
        self.assertEqual(r["details"][7], "incomplete response")
        self.assertEqual(r["details"][5], "overlong response")

    def test_two_identical_requests_need_two_answers_and_a_stale_answer_never_approves(self):
        s = self.session("identical")
        code1 = s.next_prompt(1)
        s.send(f"yes {code1}\nyes {code1}\n")       # the answer AND a pre-typed copy for the next prompt
        code2 = s.next_prompt(2)
        self.assertNotEqual(code1, code2)             # every prompt has its own fresh code
        self.assertEqual(s.wait_exit(20), 0)
        r = self.result()
        self.assertEqual(r["outcomes"], ["approved", "declined"])
        self.assertEqual(r["details"][1], "invalid response")
        self.assertIn("typed-ahead input is queued", s.buf)  # said so, instead of silently discarding it

    def test_abort_answer_is_distinct_from_denial(self):
        s = self.session("single")
        s.next_prompt(1)
        s.send("q\n")
        self.assertEqual(s.wait_exit(20), 0)
        self.assertEqual(self.result()["outcomes"], ["cancelled"])


class Display(PtyCase):
    def test_untrusted_strings_are_escaped_and_the_approved_data_is_untouched(self):
        s = self.session("escape")
        code = s.next_prompt(1)
        self.assertNotIn(b"\x1b", s.raw)             # no escape sequence of ours or the attacker's reaches the terminal
        self.assertNotIn(b"\x07", s.raw)
        self.assertNotIn("\u202e".encode(), s.raw)
        self.assertNotIn(b"\x00", s.raw)
        for shown in ("\\x1b[2J", "\\x1b]0;pwned\\x07", "\\u202e", "\\n", "\\r"):
            self.assertIn(shown, s.buf)
        self.assertIn("a b/ü.txt", s.buf)
        s.send(f"yes {code}\n")
        self.assertEqual(s.wait_exit(20), 0)
        r = self.result()
        self.assertEqual(r["outcomes"], ["approved"])
        self.assertTrue(r["content_intact"] and r["fingerprint_intact"])

    def test_large_content_preview_paging_and_unreviewable_refusal(self):
        s = self.session("paging")
        code = s.next_prompt(1)
        self.assertIn("PREVIEW: 400 of 1610 chars shown", s.buf)
        self.assertNotIn("TAIL", s.buf)               # the preview does not pretend to be the whole request
        mark = len(s.buf)
        s.send("v\n")
        s.wait_for(r"\[page 1/2\]", 20, start=mark)
        self.assertIn("MIDDLE", s.buf[mark:])
        s.send("v\n")
        s.wait_for(r"\[page 2/2\]", 20, start=mark)
        self.assertIn("TAIL", s.buf[mark:])
        s.send(f"yes {code}\n")
        self.assertEqual(s.wait_exit(20), 0)
        self.assertEqual(self.result()["outcomes"], ["approved"])
        s2 = self.session("big")
        self.assertEqual(s2.wait_exit(20), 0)
        r = self.result()
        self.assertEqual((r["outcomes"], r["details"]), (["unreviewable"], ["too large to review"]))
        self.assertNotIn("=== AgentBox: approval needed", s2.buf)  # no prompt was offered for it


class Ineligible(PtyCase):
    def test_piped_yes_never_approves_even_with_a_controlling_terminal(self):
        s = self.session("single", stdin_data=b"yes\nyes\ny\nyes AAAA\n")
        self.assertEqual(s.wait_exit(20), 0)
        r = self.result()
        self.assertEqual((r["outcomes"], r["details"]), (["unavailable"], ["stdin is not a terminal"]))
        self.assertNotIn("approval needed", s.buf)    # and it did not even draw a prompt

    def test_background_job_does_not_prompt_or_steal_input(self):
        s = self.session("background")
        t0 = time.monotonic()
        self.assertEqual(s.wait_exit(20), 0)
        self.assertLess(time.monotonic() - t0, 10)
        r = self.result()
        self.assertEqual((r["outcomes"], r["details"]),
                         (["unavailable"], ["not in the terminal's foreground process group"]))
        self.assertNotIn("approval needed", s.buf)

    def test_no_controlling_terminal_at_all(self):
        for stdin in (subprocess.DEVNULL, subprocess.PIPE):
            p = subprocess.Popen([PY, "-I", DRIVER, "single", self.out], stdin=stdin, start_new_session=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                p.communicate(input=b"yes\nyes\n" if stdin == subprocess.PIPE else None, timeout=20)
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()
            r = self.result()
            self.assertEqual(r["outcomes"], ["unavailable"])
            self.assertEqual(r["details"], ["stdin is not a terminal"])

    def test_closed_stdin(self):
        p = subprocess.run([PY, "-I", "-c", "import os,sys;os.close(0);os.execv(sys.argv[1], sys.argv[1:])", PY, "-I",
                            DRIVER, "single", self.out], timeout=20, capture_output=True, start_new_session=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.result()["outcomes"], ["unavailable"])


class Deadlines(PtyCase):
    def test_unanswered_prompt_expires_by_the_deadline_without_hanging(self):
        s = self.session("short", "1.5")
        s.next_prompt(1)
        t0 = time.monotonic()
        self.assertEqual(s.wait_exit(20), 0)
        self.assertLess(time.monotonic() - t0, 4)
        r = self.result()
        self.assertEqual((r["outcomes"], r["details"]), (["expired"], ["deadline reached while waiting"]))
        self.assertIn("nothing was approved", s.buf)

    def test_an_answer_that_arrives_after_the_deadline_cannot_approve(self):
        s = self.session("short", "1.2")
        code = s.next_prompt(1)
        time.sleep(1.6)  # the answer is typed only after the deadline has passed
        try:
            s.send(f"yes {code}\n")
        except OSError:
            pass
        self.assertEqual(s.wait_exit(20), 0)
        self.assertEqual(self.result()["outcomes"], ["expired"])

    def test_sigint_and_sigterm_interrupt_the_wait_promptly(self):
        for sig in (signal.SIGINT,):
            s = self.session("wait")
            s.next_prompt(1)
            t0 = time.monotonic()
            s.signal(sig)
            self.assertEqual(s.wait_exit(20), 0)
            self.assertLess(time.monotonic() - t0, 3)
            r = self.result()
            self.assertTrue(r["interrupted"])
            self.assertEqual(r["outcomes"], [])

        s = self.session("wait")
        s.next_prompt(1)
        t0 = time.monotonic()
        s.signal(signal.SIGTERM)  # no handler in this driver: default action ends the process at once
        s.wait_exit(20)
        self.assertLess(time.monotonic() - t0, 3)


if __name__ == "__main__":
    unittest.main()
