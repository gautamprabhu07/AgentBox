"""Human approval on a real terminal.

Design (all of it is default-deny):
  * Eligibility is checked BEFORE /dev/tty is opened: stdin must itself be a terminal, it must be
    the controlling terminal, this process must be in its foreground process group, and the line
    discipline must be in line mode. Anything else (pipe, file, closed stdin, no ctty, background
    job) returns "unavailable". There is no hidden fallback channel and no way to pre-answer.
  * The prompt and the answer both use that same terminal. Piped "yes" is never read.
  * An answer must be `yes <CODE>` (or `y <CODE>`) where CODE is a fresh random 4-character code
    shown in this very prompt. Stale or typed-ahead text cannot contain it, so it can never approve
    a later call. Typed-ahead input is NOT discarded (it may belong to someone else); it is left
    queued, we say so, and it will be read as the next answer (and denied).
  * Reads are bounded (256 bytes per answer) and every wait is a poll with the absolute deadline.
    No terminal attribute is ever changed, so there is nothing to restore.
  * Everything shown from untrusted data is escaped; the approved data itself is never altered.
"""
from __future__ import annotations

import errno
import os
import secrets
import select
import termios
import time
import unicodedata

from . import approval as ap

CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"  # no 0/O/1/I lookalikes
CODE_LENGTH = 4
MAX_ANSWER_BYTES = 256
FIELD_PREVIEW_CHARS = 400
PAGE_CHARS = 1000
REVIEW_LIMIT_CHARS = 16 * 1024  # larger than this cannot be reviewed safely: refuse instead of rubber-stamping
PYTHON_NAMES = {"python", "python3"}

_NAMED = {"\n": "\\n", "\r": "\\r", "\t": "\\t", "\\": "\\\\", '"': '\\"'}


def escape_text(s: str, limit: int | None = None) -> str:
    """A quoted, unambiguous rendering. Control, format (incl. bidi), separator, private and
    unassigned characters are shown as escapes; ordinary letters/symbols (any script) pass through."""
    out = []
    for ch in s if limit is None else s[:limit]:
        if ch in _NAMED:
            out.append(_NAMED[ch])
        elif ch == " " or (32 < ord(ch) < 127):
            out.append(ch)
        elif unicodedata.category(ch)[0] in "CZ" or ord(ch) < 32 or ord(ch) == 127:
            n = ord(ch)
            out.append(f"\\x{n:02x}" if n < 0x100 else f"\\u{n:04x}" if n < 0x10000 else f"\\U{n:08x}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def review_fields(inv) -> list:
    """(label, full_text) pairs that together describe exactly what will happen."""
    if inv.tool == "shell":
        return [(f"arg[{i}]", a) for i, a in enumerate(inv.argv)]
    if inv.tool == "write_file":
        return [("path", inv.path), ("content", inv.content)]
    return [("path", inv.path)]


def _pages(fields) -> list:
    """Continuation pages for fields longer than the inline preview."""
    pages = []
    for label, text in fields:
        for start in range(FIELD_PREVIEW_CHARS, len(text), PAGE_CHARS):
            end = min(start + PAGE_CHARS, len(text))
            pages.append(f"[{label}, chars {start}-{end} of {len(text)}]\n  {escape_text(text[start:end])}")
    return pages


def render_request(req, code: str, remaining: float) -> str:
    inv = req.invocation
    lines = ["", "=== AgentBox: approval needed ===",
             f"call #{req.call_id}   id {req.fingerprint[:8]}   time left {int(remaining)}s", f"tool  {inv.tool}"]
    fields = review_fields(inv)
    if inv.tool == "shell":
        lines.append("run   one program with these exact arguments (no shell, nothing is re-parsed):")
    elif inv.tool == "write_file":
        lines.append("write a file inside the sandbox workspace (/work); an existing file is replaced:")
    else:
        lines.append("read a file inside the sandbox workspace (/work):")
    for label, text in fields:
        shown = escape_text(text, FIELD_PREVIEW_CHARS)
        if len(text) > FIELD_PREVIEW_CHARS:
            shown += f"  ... [PREVIEW: {FIELD_PREVIEW_CHARS} of {len(text)} chars shown; type v to page through the rest]"
        elif label == "content":
            shown += f"   ({len(text)} chars, shown in full)"
        lines.append(f"  {label:<8}{shown}")
    if inv.tool == "shell" and inv.argv[0] in PYTHON_NAMES:
        lines.append("note  python runs arbitrary code. The sandbox stops it creating processes/threads or using")
        lines.append("      sockets, but it CAN read, change or delete any file in /work and replace itself with")
        lines.append("      another program in place. Review the code above as a whole, not just the program name.")
    lines.append(f"Approve: type  yes {code}   |  deny: n  |  stop the whole run: q   (anything else denies)")
    return "\n".join(lines) + "\n> "


class TerminalApprover:
    """Approver for a real, foreground, controlling terminal. See module docstring."""

    def __init__(self, stdin_fd: int = 0, tty_path: str = "/dev/tty", clock=time.monotonic):
        self._stdin_fd, self._tty_path, self._clock = stdin_fd, tty_path, clock
        self.last_detail: str | None = None
        self._last_code = ""

    # ----- eligibility -----
    def _open_eligible(self):
        """Return an open fd on the controlling terminal, or (None, reason). Never reads or blocks."""
        try:
            if not os.isatty(self._stdin_fd):
                return None, "stdin is not a terminal"
        except OSError:
            return None, "stdin is not usable"
        try:  # stdin's terminal must be THIS session's controlling terminal (so /dev/tty is that same device)
            if _tty_session(self._stdin_fd) != os.getsid(0):
                return None, "stdin is not the controlling terminal"
        except OSError:
            return None, "stdin is not the controlling terminal"
        try:
            fd = os.open(self._tty_path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
        except OSError:
            return None, "no controlling terminal"
        try:
            if os.tcgetpgrp(fd) != os.getpgrp():
                raise _Ineligible("not in the terminal's foreground process group")
            if not termios.tcgetattr(fd)[3] & termios.ICANON:
                raise _Ineligible("terminal is not in line mode")
        except _Ineligible as exc:
            os.close(fd)
            return None, str(exc)
        except (OSError, termios.error):
            os.close(fd)
            return None, "terminal state could not be verified"
        return fd, None

    # ----- I/O with bounded waits -----
    def _write(self, fd, text: str, deadline: float) -> bool:
        data = text.encode("utf-8", "replace")
        while data:
            left = deadline - self._clock()
            if left <= 0:
                return False
            try:
                _, w, _ = select.select([], [fd], [], min(left, 0.25))
                if w:
                    n = os.write(fd, data)
                    data = data[n:]
            except BlockingIOError:
                continue
            except OSError:
                return False
        return True

    def _read_line(self, fd, deadline: float):
        """('line', text) | ('eof', None) | ('incomplete', None) | ('overlong', None) | ('timeout', None)."""
        buf, overlong, total = b"", False, 0
        while True:
            left = deadline - self._clock()
            if left <= 0:
                return "timeout", None
            try:
                r, _, _ = select.select([fd], [], [], min(left, 0.25))
            except (OSError, ValueError):
                return "eof", None
            if not r:
                continue
            try:
                chunk = os.read(fd, 1024)
            except BlockingIOError:
                continue
            except OSError as exc:
                return ("eof", None) if exc.errno in (errno.EIO, errno.EBADF) else ("eof", None)
            if not chunk:
                return "eof", None
            total += len(chunk)
            nl = chunk.find(b"\n")
            if nl >= 0:
                buf += chunk[:nl]
                if len(buf) > MAX_ANSWER_BYTES or overlong:
                    return "overlong", None
                return "line", buf.decode("utf-8", "replace")
            if len(chunk) < 1024 and not overlong and len(buf) + len(chunk) <= MAX_ANSWER_BYTES:
                return "incomplete", None  # canonical read ended without newline: EOF key mid-line
            overlong = overlong or len(buf) + len(chunk) > MAX_ANSWER_BYTES
            buf += chunk[: MAX_ANSWER_BYTES + 1]
            if total > 64 * 1024:
                return "overlong", None

    def _fresh_code(self) -> str:
        while True:
            code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LENGTH))
            if code != self._last_code:
                self._last_code = code
                return code

    # ----- the contract -----
    def request(self, req) -> str:
        self.last_detail = None
        deadline = self._clock() + max(0.0, req.remaining_seconds)
        fd, reason = self._open_eligible()
        if fd is None:
            self.last_detail = reason
            return ap.UNAVAILABLE
        try:
            return self._ask(fd, req, deadline)
        finally:
            os.close(fd)

    def _ask(self, fd, req, deadline: float) -> str:
        inv = req.invocation
        fields = review_fields(inv)
        if sum(len(t) for _, t in fields) > REVIEW_LIMIT_CHARS:
            self._write(fd, f"\nAgentBox: call #{req.call_id} is too large to review safely "
                            f"(over {REVIEW_LIMIT_CHARS} chars); it is NOT approved.\n", deadline + 1)
            self.last_detail = "too large to review"
            return ap.UNREVIEWABLE
        code = self._fresh_code()
        pages = _pages(fields)
        if not self._write(fd, render_request(req, code, max(0.0, deadline - self._clock())), deadline):
            self.last_detail = "could not write the prompt"
            return ap.EXPIRED if self._clock() >= deadline else ap.UNAVAILABLE
        shown = 0
        while True:
            kind, text = self._read_line(fd, deadline)
            if kind == "timeout":
                self._write(fd, "\n(time budget ran out; nothing was approved)\n", self._clock() + 1)
                self.last_detail = "deadline reached while waiting"
                return ap.EXPIRED
            if kind == "eof":
                self.last_detail = "end of input"
                self._write(fd, "\n(end of input: denied)\n", self._clock() + 1)
                return ap.EOF_
            if kind in ("incomplete", "overlong"):
                self.last_detail = f"{kind} response"
                self._write(fd, f"({kind} response: denied)\n", self._clock() + 1)
                return ap.DECLINED
            answer = text.strip()
            low = answer.lower()
            if low in ("v", "view") and shown < len(pages):
                self._write(fd, pages[shown] + f"\n[page {shown + 1}/{len(pages)}]\n> ", deadline)
                shown += 1
                continue
            if low in ("v", "view"):
                self._write(fd, "(nothing more to show)\n> ", deadline)
                continue
            if low in ("q", "quit", "abort"):
                self.last_detail = "operator stopped the run"
                self._write(fd, "(stopping the run)\n", self._clock() + 1)
                return ap.CANCELLED
            parts = answer.split()
            if len(parts) == 2 and parts[0].lower() in ("y", "yes") and parts[1].upper() == code:
                if self._clock() >= deadline:
                    self.last_detail = "deadline reached"
                    return ap.EXPIRED
                self._note_queued(fd)
                self._write(fd, "(approved)\n", self._clock() + 1)
                return ap.APPROVED
            self.last_detail = "denied by operator" if low in ("n", "no") else "invalid response"
            self._note_queued(fd)
            self._write(fd, "(denied)\n" if low in ("n", "no") else "(not a valid approval for this call: denied)\n",
                        self._clock() + 1)
            return ap.DECLINED

    def _note_queued(self, fd):
        try:
            r, _, _ = select.select([fd], [], [], 0)
        except (OSError, ValueError):
            return
        if r:
            self._write(fd, "(note: more typed-ahead input is queued; it cannot approve anything and will be "
                            "read as the answer to the next prompt)\n", self._clock() + 1)


def _tty_session(fd: int) -> int:
    """Session that owns this terminal. tcgetpgrp() fails with ENOTTY unless `fd` is the calling process's
    controlling terminal, so a pty belonging to some other session is rejected here."""
    return os.getsid(os.tcgetpgrp(fd))


class _Ineligible(Exception):
    pass
