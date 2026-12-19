"""Pure display logic of the terminal approver, and its refusal to run without a real terminal."""
import os
import re
import tempfile
import unittest

from agentbox_core import approval as ap
from agentbox_core import terminal as t
from agentbox_core.policy import Invocation

ESC = "\x1b"


def req(inv, call_id=3, remaining=42.9):
    return ap.ApprovalRequest(call_id, inv, inv.fingerprint(), remaining)


class Escaping(unittest.TestCase):
    def test_controls_escapes_and_bidi_are_made_visible(self):
        hostile = f"{ESC}[2J{ESC}]0;pwned\x07 \x00 \u202e evil \u200b \u2066 \u0085 \u2028 \udc80 \r\n\t\\ \" end"
        shown = t.escape_text(hostile)
        for raw in (ESC, "\x07", "\x00", "\u202e", "\u200b", "\u2066", "\u0085", "\u2028", "\r", "\n", "\t"):
            self.assertNotIn(raw, shown)
        self.assertIn("\\x1b[2J", shown)
        self.assertIn("\\u202e", shown)
        self.assertIn("\\\\", shown)
        self.assertIn('\\"', shown)
        self.assertTrue(shown.startswith('"') and shown.endswith('"'))

    def test_ordinary_text_of_any_script_is_left_readable(self):
        self.assertEqual(t.escape_text("héllo ✓ 日本 ß"), '"héllo ✓ 日本 ß"')

    def test_limit_applies_to_input_characters(self):
        self.assertEqual(t.escape_text("abcdef", 3), '"abc"')


class Rendering(unittest.TestCase):
    def assertClean(self, text):
        for ch in text:
            self.assertTrue(ch == "\n" or ord(ch) >= 32 and ord(ch) != 127 and ch not in "\u202e\u2066\u200b", repr(ch))

    def test_shell_shows_separate_unambiguous_arguments_and_python_scope(self):
        inv = Invocation("shell", argv=("python3", "-c", "print('a b')", "", f"x{ESC}y\u202e"))
        out = t.render_request(req(inv), "K7P2", 42.9)
        self.assertClean(out)
        for needle in ('arg[0]', 'arg[1]', 'arg[2]', 'arg[3]  ""', "call #3", inv.fingerprint()[:8], "42s",
                       "yes K7P2", "arbitrary code", "replace itself", "\\x1b", "\\u202e"):
            self.assertIn(needle, out)
        self.assertNotIn(inv.fingerprint(), out)  # only a short id is shown

    def test_non_python_shell_has_no_python_note(self):
        out = t.render_request(req(Invocation("shell", argv=("ls", "-l"))), "ABCD", 5)
        self.assertNotIn("arbitrary code", out)

    def test_write_shows_target_and_exact_small_content(self):
        inv = Invocation("write_file", path="d/a b.txt", content="line1\nline2 \u202e\n")
        out = t.render_request(req(inv), "ABCD", 5)
        self.assertClean(out)
        self.assertIn('"d/a b.txt"', out)
        self.assertIn('"line1\\nline2 \\u202e\\n"', out)
        self.assertIn("shown in full", out)
        self.assertIn("replaced", out)
        self.assertEqual(inv.content, "line1\nline2 \u202e\n")  # the approved data is not touched

    def test_read_has_path_only(self):
        out = t.render_request(req(Invocation("read_file", path="n.txt")), "ABCD", 5)
        self.assertIn('"n.txt"', out)
        self.assertNotIn("content", out)

    def test_large_content_is_a_labelled_preview_with_paging(self):
        content = "A" * 400 + "B" * 2500 + "C" * 10
        inv = Invocation("write_file", path="big.txt", content=content)
        out = t.render_request(req(inv), "ABCD", 5)
        self.assertIn("PREVIEW: 400 of 2910 chars shown", out)
        self.assertNotIn("B", out.split("PREVIEW")[0].split('"A')[1])  # nothing past the preview leaks in
        pages = t._pages(t.review_fields(inv))
        self.assertEqual(len(pages), 3)
        self.assertIn("chars 400-1400 of 2910", pages[0])
        rebuilt = "".join(re.search(r'"(.*)"$', p, re.S).group(1) for p in pages)
        self.assertEqual(rebuilt, "B" * 2500 + "C" * 10)  # preview + pages cover every character

    def test_every_field_is_reviewable_not_just_the_first(self):
        inv = Invocation("shell", argv=("python3", "-c", "x" * 1500, "y" * 900))
        pages = t._pages(t.review_fields(inv))
        labels = {re.match(r"\[(arg\[\d\])", p).group(1) for p in pages}
        self.assertEqual(labels, {"arg[2]", "arg[3]"})

    def test_fresh_codes_differ_between_consecutive_prompts(self):
        a = t.TerminalApprover()
        codes = [a._fresh_code() for _ in range(200)]
        self.assertTrue(all(c != d for c, d in zip(codes, codes[1:])))
        self.assertTrue(all(len(c) == 4 and set(c) <= set(t.CODE_ALPHABET) for c in codes))


class NoTerminal(unittest.TestCase):
    """Eligibility is decided before /dev/tty is touched; these need no PTY."""

    def ask(self, stdin_fd):
        a = t.TerminalApprover(stdin_fd=stdin_fd, tty_path="/nonexistent/tty")  # never reached when ineligible
        return a.request(req(Invocation("shell", argv=("ls",)))), a.last_detail

    def test_pipe_with_yes_never_approves(self):
        r, w = os.pipe()
        os.write(w, b"yes\nyes\ny\n")
        os.close(w)
        self.assertEqual(self.ask(r), (ap.UNAVAILABLE, "stdin is not a terminal"))
        self.assertEqual(os.read(r, 100), b"yes\nyes\ny\n")  # and the input was not even consumed
        os.close(r)

    def test_file_devnull_and_closed_stdin(self):
        with tempfile.TemporaryFile() as fh:
            fh.write(b"yes\n")
            fh.seek(0)
            self.assertEqual(self.ask(fh.fileno())[0], ap.UNAVAILABLE)
        fd = os.open("/dev/null", os.O_RDONLY)
        self.assertEqual(self.ask(fd)[0], ap.UNAVAILABLE)
        os.close(fd)
        self.assertEqual(self.ask(987)[0], ap.UNAVAILABLE)  # closed / invalid descriptor


if __name__ == "__main__":
    unittest.main()
