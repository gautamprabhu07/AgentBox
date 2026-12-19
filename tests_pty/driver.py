"""Runs a TerminalApprover scenario in its own process so the PTY harness can type at it.
Results go to a JSON file (never to the terminal). Usage: python3 -I driver.py SCENARIO OUTFILE [ARG]."""
import hashlib
import json
import os
import sys
import termios
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from agentbox_core import approval as ap  # noqa: E402
from agentbox_core.policy import Invocation  # noqa: E402
from agentbox_core.terminal import TerminalApprover  # noqa: E402

scenario, out = sys.argv[1], sys.argv[2]
arg = sys.argv[3] if len(sys.argv) > 3 else ""


def make(inv, call_id, remaining):
    return ap.ApprovalRequest(call_id, inv, inv.fingerprint(), remaining)


def tty_attrs():
    try:
        return termios.tcgetattr(0)
    except termios.error:
        return None


result = {"scenario": scenario, "outcomes": [], "details": []}
approver = TerminalApprover()
before = tty_attrs()
t0 = time.monotonic()
try:
    if scenario == "sequence":  # N requests with distinct content, 30 s each
        for i in range(int(arg)):
            inv = Invocation("shell", argv=("python3", "-c", f"print({i})"))
            result["outcomes"].append(approver.request(make(inv, i + 1, 30)))
            result["details"].append(approver.last_detail)
    elif scenario == "identical":
        inv = Invocation("shell", argv=("ls", "-l"))
        for i in range(2):
            result["outcomes"].append(approver.request(make(inv, i + 1, 30)))
            result["details"].append(approver.last_detail)
    elif scenario == "escape":
        content = "\x1b[2J\x1b]0;pwned\x07 hidden \u202e txet\nline2\r\n"
        inv = Invocation("write_file", path="a b/ü.txt", content=content)
        digest = hashlib.sha256(inv.canonical()["content"].encode()).hexdigest()
        result["outcomes"].append(approver.request(make(inv, 1, 30)))
        result["content_intact"] = hashlib.sha256(inv.content.encode()).hexdigest() == digest and inv.content == content
        result["fingerprint_intact"] = inv.fingerprint() == make(inv, 1, 1).fingerprint
    elif scenario == "short":
        inv = Invocation("shell", argv=("ls",))
        result["outcomes"].append(approver.request(make(inv, 1, float(arg or 1.5))))
        result["details"].append(approver.last_detail)
    elif scenario == "single":
        inv = Invocation("shell", argv=("ls",))
        result["outcomes"].append(approver.request(make(inv, 1, 30)))
        result["details"].append(approver.last_detail)
    elif scenario == "background":
        kid = os.fork()  # the session leader cannot change group; its child becomes a real background job
        if kid == 0:
            os.setpgid(0, 0)  # a new process group in the same session: not the terminal's foreground group
            inv = Invocation("shell", argv=("ls",))
            result["outcomes"].append(approver.request(make(inv, 1, 30)))
            result["details"].append(approver.last_detail)
            result["elapsed"] = round(time.monotonic() - t0, 2)
            result["termios_unchanged"] = (before == tty_attrs())
            with open(out, "w") as fh:
                json.dump(result, fh)
            os._exit(0)
        os.waitpid(kid, 0)
        sys.exit(0)
    elif scenario == "big":
        inv = Invocation("write_file", path="big.txt", content="A" * 20000)
        result["outcomes"].append(approver.request(make(inv, 1, 30)))
        result["details"].append(approver.last_detail)
    elif scenario == "paging":
        inv = Invocation("write_file", path="long.txt", content="head-" + "B" * 395 + "MIDDLE" + "C" * 1200 + "TAIL")
        result["outcomes"].append(approver.request(make(inv, 1, 30)))
    elif scenario == "wait":  # blocks until a signal arrives
        inv = Invocation("shell", argv=("ls",))
        result["outcomes"].append(approver.request(make(inv, 1, 120)))
except KeyboardInterrupt:
    result["interrupted"] = True
result["elapsed"] = round(time.monotonic() - t0, 2)
after = tty_attrs()
result["termios_unchanged"] = (before == after)
with open(out, "w") as fh:
    json.dump(result, fh)
