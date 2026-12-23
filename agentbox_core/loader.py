"""Bounded, strict loading and schema validation of task.json and policy.yaml.

Input limits (documented choices; a hidden scenario beyond these is rejected):
  task.json <= 8 MiB, policy.yaml <= 64 KiB, nesting depth <= 32,
  script <= 10,000 turns, workspace_files <= 1,000 files of <= 1 MiB each,
  max_tool_calls <= 100,000, max_seconds <= 86,400.
"""
from __future__ import annotations

import difflib
import json
import math
import os
import stat
from dataclasses import dataclass

import yaml

from .errors import InputError
from .model import TextTurn, ToolTurn
from .paths import PathRejected, normalize_seed_files
from .policy import KNOWN_TOOLS, Policy

TASK_MAX_BYTES = 8 * 1024 * 1024
POLICY_MAX_BYTES = 64 * 1024
TRACE_MAX_BYTES = 64 * 1024 * 1024  # a valid trace may exceed the 8 MiB task limit (results alone are capped at 8 MiB)
MAX_DEPTH = 32
MAX_TURNS = 10_000
MAX_SEED_FILES = 1000
MAX_SEED_FILE_BYTES = 1024 * 1024
MAX_CALLS_LIMIT = 100_000
MAX_SECONDS_LIMIT = 86_400
MAX_LIST = 1000
DEFAULT_MAX_TOOL_CALLS = 20  # used only when budget.max_tool_calls is absent (warned)
DEFAULT_MAX_SECONDS = 120


@dataclass(frozen=True)
class Task:
    task: str
    files: dict
    script: tuple


# ---------- reading ----------

def read_bounded(path: str, limit: int, label: str) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        raise InputError(f"cannot read {label} file: {exc.strerror or 'error'}") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise InputError(f"{label} path is not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(limit + 1)
    except OSError as exc:
        raise InputError(f"cannot read {label} file: {exc.strerror or 'error'}") from None
    finally:
        os.close(fd)
    if len(data) > limit:
        raise InputError(f"{label} file is larger than {limit} bytes")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputError(f"{label} file is not valid UTF-8") from None


# ---------- strict parsers ----------

def _check_plain(value, label: str, depth: int = 0) -> None:
    """Allow only dict[str]/list/str/int/float(finite)/bool/None, bounded depth."""
    if depth > MAX_DEPTH:
        raise InputError(f"{label}: nesting is deeper than {MAX_DEPTH}")
    if value is None or isinstance(value, (bool, str, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise InputError(f"{label}: non-finite number is not allowed")
        return
    if isinstance(value, list):
        for v in value:
            _check_plain(v, label, depth + 1)
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise InputError(f"{label}: keys must be strings")
            _check_plain(v, label, depth + 1)
        return
    raise InputError(f"{label}: unsupported value type {type(value).__name__}")


def _json_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise InputError(f"duplicate key {k[:60]!r} in JSON object")
        out[k] = v
    return out


def _json_constant(name):
    raise InputError(f"non-finite number {name} is not allowed")


def parse_json(text: str, label: str):
    try:
        obj = json.loads(text, object_pairs_hook=_json_pairs, parse_constant=_json_constant)
    except InputError as exc:
        raise InputError(f"{label}: {exc}") from None
    except json.JSONDecodeError as exc:
        raise InputError(f"{label}: invalid JSON at line {exc.lineno} column {exc.colno}: {exc.msg}") from None
    except (RecursionError, ValueError):
        raise InputError(f"{label}: invalid or too deeply nested JSON") from None
    _check_plain(obj, label)
    return obj


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate keys, non-string keys, merge keys, anchors and aliases."""

    def compose_node(self, parent, index):
        ev = self.peek_event()
        if isinstance(ev, yaml.AliasEvent) or getattr(ev, "anchor", None):
            raise InputError("YAML anchors and aliases are not allowed")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        if not isinstance(node, yaml.MappingNode):
            raise InputError("expected a YAML mapping")
        result = {}
        for key_node, value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise InputError("YAML merge keys ('<<') are not allowed")
            key = self.construct_object(key_node, deep=True)
            if not isinstance(key, str):
                raise InputError(f"YAML keys must be strings (got {type(key).__name__}; quote keys like 'yes' or 'on')")
            if key in result:
                raise InputError(f"duplicate key {key[:60]!r} in YAML mapping")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def parse_yaml(text: str, label: str):
    try:
        obj = yaml.load(text, Loader=_StrictLoader)  # noqa: S506 - strict SafeLoader subclass
    except InputError as exc:
        raise InputError(f"{label}: {exc}") from None
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1} column {mark.column + 1}" if mark else ""
        raise InputError(f"{label}: invalid YAML{where}: {getattr(exc, 'problem', None) or 'syntax error'}") from None
    except RecursionError:
        raise InputError(f"{label}: YAML is too deeply nested") from None
    _check_plain(obj, label)
    return obj


# ---------- schema helpers ----------

def _mapping(value, label: str) -> dict:
    if not isinstance(value, dict):
        raise InputError(f"{label} must be a mapping/object")
    return value


def _str_list(value, label: str) -> tuple:
    if not isinstance(value, list):
        raise InputError(f"{label} must be a list of strings")
    if len(value) > MAX_LIST:
        raise InputError(f"{label} has more than {MAX_LIST} entries")
    for v in value:
        if not isinstance(v, str) or not v or len(v) > 256:
            raise InputError(f"{label} entries must be non-empty strings of at most 256 characters")
    return tuple(value)


def _unknown(d: dict, known: set, label: str, warnings: list) -> None:
    """Unknown keys are tolerated extensions, except near-misses of a known key.

    A typo such as 'require_aproval' would otherwise silently drop an approval
    requirement (or a budget), so look-alikes are rejected rather than ignored.
    """
    for k in d:
        if k in known:
            continue
        near = difflib.get_close_matches(k.lower(), sorted(known), n=1, cutoff=0.75)
        if near:
            raise InputError(f"policy key {label + k!r} looks like a typo of {label + near[0]!r}; fix it or rename it")
        warnings.append(f"unrecognized key {label + k!r} ignored")


# ---------- policy ----------

def parse_policy(obj) -> Policy:
    warnings: list = []
    root = _mapping(obj, "policy")
    _unknown(root, {"tools", "budget"}, "", warnings)
    if "tools" not in root:
        raise InputError("policy.tools is required")
    tools = _mapping(root["tools"], "policy.tools")
    # A budget key misplaced under tools was always ignored with a warning; it resembles max_calls, so set it aside
    # here rather than start rejecting it as a typo.
    _unknown({k: v for k, v in tools.items() if k != "max_tool_calls"},
             {"allowed", "shell", "require_approval", "max_calls"}, "tools.", warnings)
    if "max_tool_calls" in tools:
        warnings.append("unrecognized key 'tools.max_tool_calls' ignored")
    if "allowed" not in tools:
        raise InputError("policy.tools.allowed is required (use [] to allow no tools)")
    allowed = _str_list(tools["allowed"], "policy.tools.allowed")

    shell_cmds = None
    if "shell" in tools:
        shell = _mapping(tools["shell"], "policy.tools.shell")
        _unknown(shell, {"allowed_commands"}, "tools.shell.", warnings)
        if "allowed_commands" in shell:
            shell_cmds = _str_list(shell["allowed_commands"], "policy.tools.shell.allowed_commands")
    require = _str_list(tools.get("require_approval", []), "policy.tools.require_approval")

    for name in require:
        if name not in KNOWN_TOOLS:  # e.g. 'Shell': would silently drop the approval requirement
            raise InputError(f"policy.tools.require_approval names unknown tool {name[:60]!r}")
    for name in allowed:
        if name not in KNOWN_TOOLS:
            warnings.append(f"tools.allowed names unknown tool {name!r}; it can never match")
    if shell_cmds:
        for cmd in shell_cmds:
            if cmd != cmd.strip() or "/" in cmd or " " in cmd:
                warnings.append(f"allowed_commands entry {cmd!r} is not a bare name and can never match")

    max_calls = {}
    if "max_calls" in tools:
        for name, limit in _mapping(tools["max_calls"], "policy.tools.max_calls").items():
            if name not in KNOWN_TOOLS:
                raise InputError(f"policy.tools.max_calls names unknown tool {str(name)[:60]!r}")
            if isinstance(limit, bool) or not isinstance(limit, int) or not 0 <= limit <= MAX_CALLS_LIMIT:
                raise InputError(f"policy.tools.max_calls.{name} must be an integer between 0 and {MAX_CALLS_LIMIT}")
            max_calls[name] = limit

    budget_obj = root.get("budget", {})
    budget = _mapping(budget_obj, "policy.budget")
    _unknown(budget, {"max_tool_calls", "max_seconds"}, "budget.", warnings)
    if "max_tool_calls" in budget:
        calls = budget["max_tool_calls"]
        if isinstance(calls, bool) or not isinstance(calls, int):
            raise InputError("policy.budget.max_tool_calls must be an integer (not a boolean or decimal)")
        if calls < 0 or calls > MAX_CALLS_LIMIT:
            raise InputError(f"policy.budget.max_tool_calls must be between 0 and {MAX_CALLS_LIMIT}")
    else:
        calls = DEFAULT_MAX_TOOL_CALLS
        warnings.append(f"budget.max_tool_calls missing; using default {DEFAULT_MAX_TOOL_CALLS}")
    if "max_seconds" in budget:
        secs = budget["max_seconds"]
        if isinstance(secs, bool) or not isinstance(secs, (int, float)):
            raise InputError("policy.budget.max_seconds must be a number (not a boolean)")
        if not math.isfinite(secs) or secs < 0 or secs > MAX_SECONDS_LIMIT:
            raise InputError(f"policy.budget.max_seconds must be finite and between 0 and {MAX_SECONDS_LIMIT}")
        secs = float(secs)
    else:
        secs = float(DEFAULT_MAX_SECONDS)
        warnings.append(f"budget.max_seconds missing; using default {DEFAULT_MAX_SECONDS}")

    return Policy(
        allowed_tools=frozenset(allowed),
        shell_allowed_commands=shell_cmds,
        require_approval=frozenset(require),
        max_tool_calls=calls,
        max_seconds=secs,
        warnings=tuple(warnings),
        max_calls=tuple(sorted(max_calls.items())),
    )


# ---------- task ----------

def _parse_turn(turn, idx: int, where: str | None = None):
    where = where or f"task.script[{idx}]"
    if not isinstance(turn, dict):
        raise InputError(f"{where} must be an object with 'text' or 'tool_call'")
    keys = set(turn)
    if keys == {"text"}:
        if not isinstance(turn["text"], str):
            raise InputError(f"{where}.text must be a string")
        return TextTurn(turn["text"])
    if keys == {"tool_call"}:
        tc = turn["tool_call"]
        if not isinstance(tc, dict):
            raise InputError(f"{where}.tool_call must be an object")
        extra = sorted(set(tc) - {"name", "args"})
        malformed = f"tool_call has unexpected keys: {', '.join(k[:40] for k in extra)}" if extra else None
        return ToolTurn(tc.get("name"), tc.get("args"), malformed, turn)
    raise InputError(f"{where} must have exactly one key: 'text' or 'tool_call'")


parse_turn = _parse_turn  # public name: `compare` re-parses a recorded raw turn with the very same rules


def parse_task(obj) -> Task:
    root = _mapping(obj, "task")
    if "task" not in root or not isinstance(root["task"], str):
        raise InputError("task.task is required and must be a string")
    if "script" not in root or not isinstance(root["script"], list):
        raise InputError("task.script is required and must be a list")
    if len(root["script"]) > MAX_TURNS:
        raise InputError(f"task.script has more than {MAX_TURNS} turns")
    files_raw = root.get("workspace_files", {})
    files_raw = _mapping(files_raw, "task.workspace_files")
    if len(files_raw) > MAX_SEED_FILES:
        raise InputError(f"task.workspace_files has more than {MAX_SEED_FILES} files")
    for k, v in files_raw.items():
        if not isinstance(v, str):
            raise InputError(f"task.workspace_files[{k[:60]!r}] must be a string")
        if len(v.encode("utf-8", "replace")) > MAX_SEED_FILE_BYTES:
            raise InputError(f"task.workspace_files[{k[:60]!r}] is larger than {MAX_SEED_FILE_BYTES} bytes")
    try:
        files = normalize_seed_files(files_raw)
    except PathRejected as exc:
        raise InputError(f"task.{exc}") from None
    script = tuple(_parse_turn(t, i) for i, t in enumerate(root["script"]))
    return Task(root["task"], files, script)


def load_task(path: str) -> Task:
    return parse_task(parse_json(read_bounded(path, TASK_MAX_BYTES, "task"), "task"))


def load_trace(path: str):
    """A recorded trace, read through the same bounded, strict, no-duplicate-key path as the other inputs."""
    return parse_json(read_bounded(path, TRACE_MAX_BYTES, "trace"), "trace")


def load_policy(path: str) -> Policy:
    return parse_policy(parse_yaml(read_bounded(path, POLICY_MAX_BYTES, "policy"), "policy"))
