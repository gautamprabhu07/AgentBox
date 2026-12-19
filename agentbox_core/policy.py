"""Pure policy decision. No I/O, no Docker, no clock.

decide() validates the exact shape of a tool call, then authorization, then
approval. Denials always come before approval is considered. On allow or
needs_approval it returns one immutable Invocation; that same object is what
gets shown to the approver and dispatched to the executor.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from .paths import PathRejected, normalize_rel_path
from .shellplan import ShellRejected, plan_shell

KNOWN_TOOLS = {
    "read_file": ("path",),
    "write_file": ("path", "content"),
    "shell": ("command",),
}
MAX_CONTENT_BYTES = 1024 * 1024

ALLOWED, BLOCKED, NEEDS_APPROVAL = "allowed", "blocked", "needs_approval"


@dataclass(frozen=True)
class Policy:
    allowed_tools: frozenset
    shell_allowed_commands: tuple | None  # None = field missing (deny all); () = explicitly empty
    require_approval: frozenset
    max_tool_calls: int
    max_seconds: float
    warnings: tuple = ()


@dataclass(frozen=True)
class Invocation:
    """The exact, validated operation the executor will run. Immutable."""

    tool: str
    path: str | None = None
    content: str | None = None
    argv: tuple | None = None

    def canonical(self) -> dict:
        d: dict = {"tool": self.tool}
        if self.path is not None:
            d["path"] = self.path
        if self.content is not None:
            d["content"] = self.content
        if self.argv is not None:
            d["argv"] = list(self.argv)
        return d

    def fingerprint(self) -> str:
        blob = json.dumps(self.canonical(), sort_keys=True, ensure_ascii=True).encode()
        return hashlib.sha256(blob).hexdigest()

    def describe(self, limit: int = 200) -> str:
        if self.tool == "shell":
            text = "shell: " + " ".join(repr(a) for a in (self.argv or ()))
        elif self.tool == "write_file":
            text = f"write_file: {self.path!r} ({len(self.content or '')} chars)"
        else:
            text = f"{self.tool}: {self.path!r}"
        return text if len(text) <= limit else text[: limit - 3] + "..."


@dataclass(frozen=True)
class Decision:
    decision: str
    rule_id: str
    reason: str
    invocation: Invocation | None = None


def _block(rule_id: str, reason: str) -> Decision:
    return Decision(BLOCKED, rule_id, reason)


def decide(policy: Policy, name: object, args: object, malformed: str | None = None) -> Decision:
    if not isinstance(name, str):
        return _block("call.malformed", "tool name must be a string")
    if name not in KNOWN_TOOLS:
        return _block("tool.unknown", f"unknown tool {name[:60]!r}; valid tools are read_file, write_file, shell")
    if name not in policy.allowed_tools:
        return _block("tool.not_allowed", f"tool {name!r} is not allowed by policy")
    if malformed:
        return _block("call.malformed", malformed)
    if not isinstance(args, dict):
        return _block("args.malformed", f"arguments for {name} must be an object")
    expected = KNOWN_TOOLS[name]
    if set(args) != set(expected):
        return _block(
            "args.malformed",
            f"{name} requires exactly the arguments {', '.join(expected)}",
        )
    for key in expected:
        if not isinstance(args[key], str):
            return _block("args.malformed", f"argument {key!r} of {name} must be a string")

    if name == "shell":
        try:
            plan = plan_shell(args["command"])
        except ShellRejected as exc:
            return _block(exc.rule_id, exc.reason)
        if policy.shell_allowed_commands is None:
            return _block("shell.allowlist_missing", "policy defines no shell.allowed_commands, so no command is allowed")
        if plan.program not in policy.shell_allowed_commands:
            return _block("shell.not_allowed", f"command {plan.program!r} is not in allowed_commands")
        inv = Invocation("shell", argv=plan.argv)
    else:
        try:
            path = normalize_rel_path(args["path"])
        except PathRejected as exc:
            return _block("path.invalid", str(exc))
        if name == "write_file":
            if len(args["content"].encode("utf-8", "replace")) > MAX_CONTENT_BYTES:
                return _block("args.malformed", "content is larger than 1 MiB")
            inv = Invocation("write_file", path=path, content=args["content"])
        else:
            inv = Invocation("read_file", path=path)

    if name in policy.require_approval:
        return Decision(NEEDS_APPROVAL, "approval.required", f"{name} requires human approval", inv)
    return Decision(ALLOWED, "policy.allowed", f"{name} is allowed by policy", inv)
