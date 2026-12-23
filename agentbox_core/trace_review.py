"""Shared reading of a RECORDED trace: structure checks, call pairing and execution state. Read-only.

A trace that passes these checks is internally consistent. That is not proof that it describes what happened on the
machine: traces are not authenticated."""
from __future__ import annotations

from .approval import APPROVED, OUTCOMES
from .errors import InputError
from .policy import ALLOWED, BLOCKED, NEEDS_APPROVAL
from .trace import STATUSES

DECISIONS = (ALLOWED, BLOCKED, NEEDS_APPROVAL)


def _int_id(value, where):
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise InputError(f"trace: {where} has an invalid call_id")
    return value


def pair_calls(steps) -> list:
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


def execution_state(result: dict | None) -> bool | None:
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


def validate_trace_structure(trace: dict) -> None:
    """Strict check for traces AgentBox generates. `compare` keeps its own, more lenient rules for minimal traces."""
    if not isinstance(trace, dict):
        raise InputError("trace: must be an object")
    if trace.get("status") not in STATUSES:
        raise InputError("trace: invalid status")
    steps = trace.get("steps")
    if not isinstance(steps, list):
        raise InputError("trace: steps must be a list")
    previous = 0
    for index, step in enumerate(steps, start=1):
        if not isinstance(step, dict):
            raise InputError(f"trace: step {index} is not an object")
        number = step.get("step")
        if type(number) is not int or number != index:
            raise InputError(f"trace: step {index} is misnumbered")
        if not isinstance(step.get("type"), str):
            raise InputError(f"trace: step {index} has no type")
        if "elapsed_ms" in step:
            elapsed = step["elapsed_ms"]
            if type(elapsed) is not int or elapsed < 0:
                raise InputError(f"trace: step {index} has an invalid elapsed time")
            if elapsed < previous:
                raise InputError(f"trace: elapsed time decreased at step {index}")
            previous = elapsed


def check_approvals(steps) -> None:
    """Strict review only (`compare` ignores approval steps). Each recorded approval belongs to exactly one earlier call
    that needed it, comes between that call's decision and result, and anything but `approved` did not execute. A trace
    with no approval steps is accepted; so is an approval without ids in a trace whose calls have none."""
    paired = pair_calls(steps)
    by_id = {call["call_id"]: (decision, result) for call, decision, result in paired if "call_id" in call}
    position = {id(step): index for index, step in enumerate(steps)}
    seen = set()
    for index, step in enumerate(steps):
        if step.get("type") != "approval" or (not by_id and "call_id" not in step):
            continue
        cid = step.get("call_id")
        if type(cid) is not int or cid not in by_id:
            raise InputError("trace: an approval refers to no recorded tool call")
        if cid in seen:
            raise InputError("trace: a tool call has two recorded approvals")
        seen.add(cid)
        decision, result = by_id[cid]
        if decision is None or decision["decision"] != NEEDS_APPROVAL:
            raise InputError("trace: an approval belongs to a call that did not need one")
        if position[id(decision)] > index or (result is not None and position[id(result)] < index):
            raise InputError("trace: an approval is out of order")
        outcome = step.get("outcome")
        if not isinstance(outcome, str) or outcome not in OUTCOMES:
            raise InputError("trace: an approval has an invalid outcome")
        if outcome != APPROVED and result is not None and execution_state(result) is not False:
            raise InputError("trace: a call that was not approved is not recorded as not executed")


def review_trace(trace: dict) -> dict:
    """Validate and summarise a trace as counts only: no arguments, results or other recorded text."""
    validate_trace_structure(trace)
    paired = pair_calls(trace["steps"])
    check_approvals(trace["steps"])
    states = [execution_state(result) for _, _, result in paired]
    missing_decisions = sum(1 for _, decision, _ in paired if decision is None)
    missing_results = sum(1 for _, _, result in paired if result is None)
    calls_used = trace.get("calls_used")
    unrecorded = type(calls_used) is int and calls_used != len(paired)   # consumed turns with no tool_call step
    unknown = sum(1 for s in states if s is None)
    return {
        "run_status": trace["status"],
        "attempts": len(paired),
        "confirmed_executed": sum(1 for s in states if s is True),
        "confirmed_not_executed": sum(1 for s in states if s is False),
        "unknown_execution": unknown,
        "missing_results": missing_results,
        "clipped_results": sum(1 for _, _, r in paired
                               if r is not None and (r.get("trace_clipped") is True or r.get("truncated") is True)),
        "record_complete": not (missing_decisions or missing_results or unknown or unrecorded),
    }


def format_trace_summary(summary: dict) -> str:
    """One diagnostic line. Not the Part B report format. "Record complete" is about the calls' records, not success."""
    return (f"Run status: {summary['run_status']} | "
            f"Requests: {summary['attempts']} | "
            f"Executed: {summary['confirmed_executed']} | "
            f"Not executed: {summary['confirmed_not_executed']} | "
            f"Unknown: {summary['unknown_execution']} | "
            f"Missing results: {summary['missing_results']} | "
            f"Clipped: {summary['clipped_results']} | "
            f"Record complete: {'yes' if summary['record_complete'] else 'no'}")


def describe_trace(trace: dict) -> str:
    """The summary line, or why the record is invalid. InputError text names positions, never recorded values."""
    try:
        return format_trace_summary(review_trace(trace))
    except InputError as exc:
        return f"Invalid record: {exc}"
