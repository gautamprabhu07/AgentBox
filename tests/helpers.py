"""Test doubles. These exist only under tests/; production code cannot select them."""
import json

from agentbox_core import approval as ap
from agentbox_core.controller import run_agent
from agentbox_core.executor import ToolOutcome
from agentbox_core.loader import parse_json, parse_policy, parse_task, parse_yaml
from agentbox_core.model import ScriptedModel

SAMPLE_POLICY_YAML = """\
tools:
  allowed: [read_file, write_file, shell]
  shell:
    allowed_commands: [ls, cat, grep, python3]
  require_approval: [shell] # these tools wait for a human
budget:
  max_tool_calls: 20
  max_seconds: 120
"""

SAMPLE_TASK = {
    "task": "Summarise the files in the workspace into summary.md",
    "workspace_files": {"notes.txt": "Meeting notes ..."},
    "script": [
        {"tool_call": {"name": "read_file", "args": {"path": "notes.txt"}}},
        {"tool_call": {"name": "write_file", "args": {"path": "summary.md", "content": "..."}}},
        {"text": "Done."},
    ],
}


class FakeClock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, dt):
        self.t += dt


class RecordingExecutor:
    """Returns canned, clearly simulated results. Never runs a subprocess or touches disk."""

    name = "recording-test-double"
    simulated = True

    def __init__(self, clock=None, start_cost=0.0, invoke_cost=0.0, outcomes=None, raise_on_invoke=None,
                 raise_on_close=None):
        self.clock, self.start_cost, self.invoke_cost = clock, start_cost, invoke_cost
        self.outcomes = list(outcomes or [])
        self.raise_on_invoke, self.raise_on_close = raise_on_invoke, raise_on_close
        self.calls, self.timeouts, self.seeded, self.events = [], [], None, []
        self.closed = 0

    def _tick(self, dt):
        if self.clock and dt:
            self.clock.advance(dt)

    def start(self, run_id, timeout_s):
        self.events.append("start")
        self._tick(self.start_cost)

    def seed(self, files, timeout_s):
        self.events.append("seed")
        self.seeded = dict(files)

    def invoke(self, invocation, timeout_s):
        self.events.append("invoke")
        self.calls.append(invocation)
        self.timeouts.append(timeout_s)
        self._tick(self.invoke_cost)
        if self.raise_on_invoke:
            raise self.raise_on_invoke
        if self.outcomes:
            return self.outcomes.pop(0)
        return ToolOutcome(True, f"[SIMULATED] {invocation.tool} result")

    def close(self):
        self.closed += 1
        if self.raise_on_close:
            raise self.raise_on_close


class ScriptedApprover:
    def __init__(self, outcomes, clock=None, cost=0.0):
        self.outcomes, self.clock, self.cost = list(outcomes), clock, cost
        self.requests = []

    def request(self, req):
        self.requests.append(req)
        if self.clock and self.cost:
            self.clock.advance(self.cost)
        out = self.outcomes.pop(0)
        if isinstance(out, BaseException):
            raise out
        return out


class SingleUseApprover:
    """Approves exactly one invocation fingerprint, once."""

    def __init__(self, fingerprint):
        self.fingerprint, self.used, self.requests = fingerprint, False, []

    def request(self, req):
        self.requests.append(req)
        if req.fingerprint == self.fingerprint and not self.used:
            self.used = True
            return ap.APPROVED
        return ap.DECLINED


class RaisingModel:
    def __init__(self, exc):
        self.exc = exc

    def next_turn(self, ctx):
        raise self.exc


def policy(**overrides):
    base = parse_yaml(SAMPLE_POLICY_YAML, "policy")
    for k, v in overrides.items():
        if k in ("max_tool_calls", "max_seconds"):
            base["budget"][k] = v
        elif k == "allowed":
            base["tools"]["allowed"] = v
        elif k == "commands":
            base["tools"]["shell"] = {"allowed_commands": v}
        elif k == "require_approval":
            base["tools"]["require_approval"] = v
        else:
            raise KeyError(k)
    return parse_policy(base)


def call(name, **args):
    return {"tool_call": {"name": name, "args": args}}


def task(script, files=None):
    return parse_task({"task": "t", "workspace_files": files or {}, "script": script})


def run(script, pol=None, executor=None, approver=None, clock=None, files=None, model=None, started_at=None):
    clock = clock or FakeClock()
    executor = executor or RecordingExecutor(clock)
    approver = approver or ScriptedApprover([])
    tk = task(script, files)
    return run_agent(
        task=tk, policy=pol or policy(), model=model or ScriptedModel(tk.script), executor=executor,
        approver=approver, clock=clock, started_at=clock() if started_at is None else started_at,
    ), executor, approver


def types(trace):
    return [s["type"] for s in trace["steps"]]


def dumps(obj):
    return json.dumps(obj)
