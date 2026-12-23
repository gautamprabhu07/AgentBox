"""Small shared readers on top of the existing test doubles (tests/helpers.py). Nothing here decides anything."""
from agentbox_core.loader import parse_policy
from tests.helpers import FakeClock, RecordingExecutor, ScriptedApprover, call, policy, run  # noqa: F401  (re-exported)


def steps(trace, kind):
    return [s for s in trace["steps"] if s["type"] == kind]


def decisions(trace):
    return [(s["decision"], s["rule_id"]) for s in steps(trace, "policy_decision")]


def read(path="notes.txt"):
    return call("read_file", path=path)


def write(path="summary.txt", content="Summary of the meeting."):
    return call("write_file", path=path, content=content)


def finished(script, rules=None, executor=None, approver=None, **kw):
    """One run of the REAL controller and policy with a simulated executor -> (trace, executor, approver)."""
    return run(script, rules, executor or RecordingExecutor(), approver, **kw)


def limited(max_calls, allowed=("read_file", "write_file", "shell"), commands=("ls",), require=(), calls=20):
    """A policy with per-tool limits, built by the REAL loader."""
    return parse_policy({"tools": {"allowed": list(allowed), "shell": {"allowed_commands": list(commands)},
                                   "require_approval": list(require), "max_calls": dict(max_calls)},
                         "budget": {"max_tool_calls": calls, "max_seconds": 60}})
