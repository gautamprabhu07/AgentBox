"""Offline policy comparison: what would a proposed policy have decided for the calls in a RECORDED trace?

Pure and side-effect free. It reads a trace object and a Policy and calls `policy.decide`, the same function a run
uses, once per recorded call. It never executes anything, never opens a path found inside the trace, never asks for
approval, and never reads a tool result's text. Recorded decisions are labelled "recorded": a trace is not
authenticated, and the script is fixed (another model could have chosen other calls).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .errors import InputError
from .loader import parse_turn
from .model import ToolTurn
from .policy import ALLOWED, BLOCKED, KNOWN_TOOLS, NEEDS_APPROVAL, decide

DECISIONS = (ALLOWED, BLOCKED, NEEDS_APPROVAL)
STATUSES = ("completed", "budget_exceeded", "stopped", "error")
RULE_ID = re.compile(r"[a-z][a-z_]*(?:\.[a-z_]+)+")  # the shape of the stable rule ids; anything else is not displayed

# change labels (what happened to the decision) -- kept apart from reachability labels (unreached / incomplete)
UNCHANGED, GATED, NEWLY_BLOCKED, AUTOMATIC, REVIEWABLE = "unchanged", "gated", "blocked", "automatic", "reviewable"
UNREACHED, INCOMPLETE = "unreached", "incomplete"


@dataclass(frozen=True)
class Call:
    number: int                 # 1-based position among the recorded tool_call steps
    tool: str | None            # a KNOWN tool name, else None (never an arbitrary recorded string)
    recorded: str | None        # recorded decision, None if the trace ended before it was written
    recorded_rule: str | None   # only if it has the stable-id shape
    proposed: str | None        # None when unreached
    proposed_rule: str | None
    change: str
    executed: bool | None       # the recorded tool_result's own `executed` flag; None = not recorded
    conditional: bool = False


@dataclass(frozen=True)
class Comparison:
    status: str
    calls: tuple
    text_turns: int
    first_change: int | None
    recorded_max_calls: int | None
    recorded_max_seconds: float | int | None
    proposed_max_calls: int
    proposed_max_seconds: float
    trace_total: int


def _int_id(value, where):
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise InputError(f"trace: {where} has an invalid call_id")
    return value


def _pair(steps) -> list:
    """-> [(call_step, decision_step | None, result_step | None)] in recorded call order, or InputError.

    Calls, decisions and results are each paired exactly once. With call_ids, one id->index map does every lookup;
    without ids, strict order is used (call, then its decision, then its optional result). A decision or result that
    cannot be tied to exactly one earlier call, a second decision or result for a call, a result before its decision,
    or ids that disagree with the trace's mode are errors, never guesses. Other step types are ignored."""
    calls, decisions, results, by_id = [], {}, {}, {}
    ids_seen = None          # True/False once the first tool_call has been seen
    open_index = None        # no-ids mode: the call still waiting for its decision
    for st in steps:
        kind = st.get("type")
        if kind == "tool_call":
            has = "call_id" in st
            if ids_seen is None:
                ids_seen = has
            elif ids_seen != has:
                raise InputError("trace: some tool calls have a call_id and some do not")
            if has:
                cid = _int_id(st["call_id"], f"tool_call {len(calls) + 1}")
                if cid in by_id:
                    raise InputError("trace: duplicate call_id among tool calls")
                by_id[cid] = len(calls)
            elif open_index is not None:
                raise InputError(f"trace: tool call {open_index + 1} has no recorded decision but a later call exists")
            calls.append(st)
            open_index = len(calls) - 1
        elif kind in ("policy_decision", "tool_result"):
            label = "policy_decision" if kind == "policy_decision" else "tool_result"
            if ids_seen:
                idx = by_id.get(_int_id(st.get("call_id"), label))
                if idx is None:
                    raise InputError(f"trace: a {label} refers to no earlier tool call")
            else:
                if "call_id" in st:
                    raise InputError(f"trace: a {label} has a call_id but the tool calls have none")
                if not calls:
                    raise InputError(f"trace: a {label} has no tool call to belong to")
                if kind == "policy_decision":
                    if open_index is None:
                        raise InputError("trace: a policy_decision has no tool call to belong to")
                    idx, open_index = open_index, None
                else:
                    idx = len(calls) - 1
            if kind == "policy_decision":
                if st.get("decision") not in DECISIONS:
                    raise InputError("trace: a policy_decision has an invalid decision label")
                if idx in decisions:
                    raise InputError(f"trace: tool call {idx + 1} has two recorded decisions")
                decisions[idx] = st
            else:
                if idx not in decisions:
                    raise InputError(f"trace: a tool_result for call {idx + 1} comes before its decision")
                if idx in results:
                    raise InputError(f"trace: tool call {idx + 1} has two recorded results")
                results[idx] = st
    for i in range(len(calls) - 1):
        if i not in decisions:
            raise InputError(f"trace: tool call {i + 1} has no recorded decision but a later call exists")
    return [(c, decisions.get(i), results.get(i)) for i, c in enumerate(calls)]


def _executed(result) -> bool | None:
    """Did the recorded run execute the call? True/False only when the trace says so without reservation.
    Explicit uncertainty beats the compatibility flag: the controller writes executed=True next to
    execution="uncertain" when it cannot confirm a dispatch. A host-watchdog timeout means the supervisor never
    answered, so execution is likewise unconfirmed. Nothing is derived from decisions, approvals, text or exit codes."""
    if result is None:
        return None
    marker = result.get("execution")
    if marker == "not_started":
        return False
    if marker is not None:
        return None                     # "uncertain", or a value this reader does not know
    if result.get("timeout_source") == "host_watchdog":
        return None
    flag = result.get("executed")
    return flag if isinstance(flag, bool) else None


def _proposed_for(step, number) -> object:
    """Re-parse the recorded raw turn with the loader's own rules when the trace has one (our traces do), and check
    that it agrees with the tool_call step; else use the step's tool/args as the minimal format gives them."""
    if "model_output" not in step:
        return step.get("tool"), step.get("args"), None
    turn = parse_turn(step["model_output"], 0, f"trace: tool call {number} model_output")
    if not isinstance(turn, ToolTurn) or turn.name != step.get("tool") or turn.args != step.get("args"):
        raise InputError(f"trace: tool call {number} disagrees with its own model_output")
    return turn.name, turn.args, turn.malformed


def _safe_rule(value):
    return value if isinstance(value, str) and len(value) <= 40 and RULE_ID.fullmatch(value) else None


def _label(old, new) -> str:
    if old == new:
        return UNCHANGED
    if new == BLOCKED:
        return NEWLY_BLOCKED
    if new == NEEDS_APPROVAL:
        return GATED if old == ALLOWED else REVIEWABLE      # blocked -> needs_approval is review, not automatic
    return AUTOMATIC                                           # -> allowed from needs_approval or blocked


def compare_trace(trace, policy) -> Comparison:
    if not isinstance(trace, dict) or not isinstance(trace.get("steps"), list) or trace.get("status") not in STATUSES:
        raise InputError("trace: needs a valid status and a steps list")
    steps = trace["steps"]
    if not all(isinstance(s, dict) and isinstance(s.get("type"), str) for s in steps):
        raise InputError("trace: every step must be an object with a type")
    paired = _pair(steps)
    limit = policy.max_tool_calls
    rows, first = [], None
    for n, (call, dec, result) in enumerate(paired, 1):
        executed = _executed(result)
        raw_tool = call.get("tool")
        tool = raw_tool if isinstance(raw_tool, str) and raw_tool in KNOWN_TOOLS else None
        rec = dec["decision"] if dec else None
        rec_rule = _safe_rule(dec.get("rule_id")) if dec else None
        if n > limit:
            rows.append(Call(n, tool, rec, rec_rule, None, None, UNREACHED, executed))
            continue
        name, args, malformed = _proposed_for(call, n)
        d = decide(policy, name, args, malformed)
        if rec is None:
            rows.append(Call(n, tool, None, None, d.decision, d.rule_id, INCOMPLETE, None))
            continue
        label = _label(rec, d.decision)
        cond = first is not None
        if label != UNCHANGED and first is None:
            first = n
        rows.append(Call(n, tool, rec, rec_rule, d.decision, d.rule_id, label, executed, cond))
    rs = trace.get("max_seconds")
    rc = trace.get("max_tool_calls")
    return Comparison(
        trace["status"], tuple(rows), sum(1 for s in steps if s["type"] == "llm"), first,
        rc if type(rc) is int else None, rs if type(rs) in (int, float) else None,
        policy.max_tool_calls, policy.max_seconds, len(paired))


# ---------- rendering (ASCII only, no color; every value is a constant, a number or a recognized name) ----------

_CHANGE_TEXT = {UNCHANGED: "unchanged", GATED: "GATED", NEWLY_BLOCKED: "BLOCKED", AUTOMATIC: "AUTOMATIC",
                REVIEWABLE: "REVIEWABLE", UNREACHED: "unreached", INCOMPLETE: "incomplete"}


def summarize(cmp: Comparison) -> dict:
    counts = {k: 0 for k in _CHANGE_TEXT}
    for c in cmp.calls:
        counts[c.change] += 1
    counts["changed"] = sum(counts[k] for k in (GATED, NEWLY_BLOCKED, AUTOMATIC, REVIEWABLE))
    counts["review"] = sum(1 for c in cmp.calls if c.proposed == NEEDS_APPROVAL)
    counts["total"] = len(cmp.calls)
    assert counts["changed"] + counts[UNCHANGED] + counts[UNREACHED] + counts[INCOMPLETE] == counts["total"]
    return counts


def render(cmp: Comparison) -> str:
    n = summarize(cmp)
    out = ["AgentBox policy comparison (offline: nothing was run, no approval asked, Docker and network not used)",
           f"Recorded run: status={cmp.status}, {cmp.trace_total} tool call(s), {cmp.text_turns} text turn(s). "
           "Recorded decisions are quoted from the trace; a trace is not authenticated.",
           f"Proposed budget: max_tool_calls={cmp.proposed_max_calls}, max_seconds={cmp.proposed_max_seconds:g}",
           ""]
    if not cmp.calls:
        out.append("Empty run: the trace has no tool calls, so there is nothing to compare.")
        return "\n".join(out) + "\n"
    out.append(" #  tool        recorded        proposed        change      ran   rule (proposed)     note")
    for c in cmp.calls:
        ran = {True: "yes", False: "no", None: "?"}[c.executed]
        note = "first change" if c.number == cmp.first_change else ("conditional ~" if c.conditional else "")
        out.append(f"{c.number:>2}  {(c.tool or 'other'):<10}  {(c.recorded or 'none'):<14}  {(c.proposed or '-'):<14}  "
                   f"{_CHANGE_TEXT[c.change]:<10}  {ran:<4}  {(c.proposed_rule or '-'):<18}  {note}".rstrip())
    out += ["",
            f"Summary ({n['total']} recorded call(s)): {n['changed']} changed, {n[UNCHANGED]} unchanged, "
            f"{n[UNREACHED]} unreached, {n[INCOMPLETE]} incomplete",
            f"  newly gated (allowed -> needs_approval):          {n[GATED]}",
            f"  newly blocked (-> blocked):                       {n[NEWLY_BLOCKED]}",
            f"  new automatic permissions (-> allowed):           {n[AUTOMATIC]}",
            f"  now reviewable (blocked -> needs_approval):       {n[REVIEWABLE]}",
            f"  would require review (proposed needs_approval):   {n['review']}"]
    by_tool = {}
    for c in cmp.calls:
        if c.change not in (UNREACHED, INCOMPLETE):
            t = by_tool.setdefault(c.tool or "other", {})
            t[c.change] = t.get(c.change, 0) + 1
    if by_tool:
        out.append("  by tool: " + "; ".join(f"{t}: " + ", ".join(f"{v} {_CHANGE_TEXT[k]}" for k, v in sorted(d.items()))
                                             for t, d in sorted(by_tool.items())))
    first = next((c for c in cmp.calls if c.number == cmp.first_change), None)
    out.append("")
    if first:
        out.append(f"First change: call {first.number} ({first.tool or 'other'}): {first.recorded} -> {first.proposed} "
                   f"[{first.proposed_rule}]. Rows marked '~' come after it and are CONDITIONAL: the earlier change could alter the "
                   "workspace, approvals or results they depend on, and the script is fixed (another model might choose other calls).")
    else:
        out.append("First change: none among the reached calls.")
    notes = []
    if n[UNREACHED]:
        notes.append(f"{n[UNREACHED]} call(s) come after the proposed limit of {cmp.proposed_max_calls} tool calls and would "
                     "not be reached; they are not counted as blocked, allowed or unchanged.")
    if n[INCOMPLETE]:
        notes.append("INCOMPLETE: the trace ends before the last call's decision was recorded, so that call has no recorded decision.")
    if cmp.recorded_max_calls is not None and cmp.proposed_max_calls > cmp.recorded_max_calls:
        notes.append(f"The proposed limit ({cmp.proposed_max_calls}) is higher than the recorded one ({cmp.recorded_max_calls}); "
                     "no calls are invented, and the final status cannot be inferred from this trace.")
    if cmp.status != "completed":
        notes.append(f"The recorded run ended with status {cmp.status}; script turns it never reached are not in the trace.")
    if cmp.recorded_max_seconds is not None and float(cmp.recorded_max_seconds) != float(cmp.proposed_max_seconds):
        notes.append(f"max_seconds changes from {cmp.recorded_max_seconds:g} to {cmp.proposed_max_seconds:g}: wall-clock "
                     "outcomes cannot be predicted from this trace and none is enforced or predicted here.")
    notes.append("'ran': yes/no from the recorded run; '?' means uncertain (interrupted in flight, host-watchdog timeout) or "
                 "not recorded. A call that ran and failed was still allowed by policy.")
    out += ["Notes:"] + [f"  - {x}" for x in notes]
    return "\n".join(out) + "\n"
