"""Pure shell command planner. Never executes or looks up anything.

Grammar (single simple command, no shell involved at execution time):
  - words separated by spaces/tabs
  - 'single quotes' are fully literal
  - "double quotes" are literal except \\" and \\\\ ; `$`, backtick and any other
    backslash are rejected inside them (a real shell would expand them, so a
    literal reading would be misleading: use single quotes)
  - adjacent quoted/unquoted pieces join into one word, as in sh
  - unquoted | & ; < > ( ) $ ` \\ ! * ? [ ] { } ~ # and control chars/newlines are rejected
The first word must be a bare executable name (no '/'), matched exactly
against the policy later. The resulting argv is passed as-is, never re-parsed.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

MAX_COMMAND_BYTES = 8192
MAX_ARGS = 256
BARE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,254}")
_UNQUOTED_FORBIDDEN = set("|&;<>()$`\\!*?[]{}~#")


class ShellRejected(ValueError):
    def __init__(self, rule_id: str, reason: str):
        super().__init__(reason)
        self.rule_id = rule_id
        self.reason = reason


@dataclass(frozen=True)
class ShellPlan:
    argv: tuple[str, ...]

    @property
    def program(self) -> str:
        return self.argv[0]


def _bad_control(c: str, allow_ws: bool) -> bool:
    o = ord(c)
    if o == 127 or o == 0:
        return True
    if o < 32:
        return not (allow_ws and c in "\t\n")
    return False


def plan_shell(command: str) -> ShellPlan:
    if len(command.encode("utf-8", "replace")) > MAX_COMMAND_BYTES:
        raise ShellRejected("shell.syntax", f"command is longer than {MAX_COMMAND_BYTES} bytes")
    argv: list[str] = []
    cur: list[str] = []
    has_word = False
    state: str | None = None  # None, "'" or '"'
    i, n = 0, len(command)
    while i < n:
        c = command[i]
        if state is None:
            if c in " \t":
                if has_word:
                    argv.append("".join(cur))
                    cur, has_word = [], False
            elif c == "'" or c == '"':
                state, has_word = c, True
            elif c in _UNQUOTED_FORBIDDEN or _bad_control(c, allow_ws=False):
                raise ShellRejected(
                    "shell.syntax",
                    f"unsupported unquoted character {c!r}: only a single simple command is allowed "
                    "(no pipes, redirects, expansion, globbing or command chaining)",
                )
            else:
                cur.append(c)
                has_word = True
        elif state == "'":
            if c == "'":
                state = None
            elif _bad_control(c, allow_ws=True):
                raise ShellRejected("shell.syntax", "control character inside quotes")
            else:
                cur.append(c)
        else:
            if c == '"':
                state = None
            elif c == "\\":
                nxt = command[i + 1] if i + 1 < n else ""
                if nxt in ('"', "\\"):
                    cur.append(nxt)
                    i += 1
                else:
                    raise ShellRejected(
                        "shell.syntax", "backslash inside double quotes is ambiguous; use single quotes"
                    )
            elif c in "$`":
                raise ShellRejected(
                    "shell.syntax", f"{c!r} inside double quotes would expand in a shell; use single quotes"
                )
            elif _bad_control(c, allow_ws=True):
                raise ShellRejected("shell.syntax", "control character inside quotes")
            else:
                cur.append(c)
        i += 1
    if state is not None:
        raise ShellRejected("shell.syntax", "unterminated quote")
    if has_word:
        argv.append("".join(cur))
    if not argv:
        raise ShellRejected("shell.empty", "command is empty")
    if len(argv) > MAX_ARGS:
        raise ShellRejected("shell.syntax", f"more than {MAX_ARGS} arguments")
    if not BARE_NAME.fullmatch(argv[0]):
        raise ShellRejected(
            "shell.program",
            "the program must be a bare executable name (letters, digits, . _ + -); "
            "paths, variable assignments and quoted oddities are not accepted",
        )
    return ShellPlan(tuple(argv))
