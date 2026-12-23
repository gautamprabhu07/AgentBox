"""The run loop: model -> policy -> (approval) -> executor -> trace.

All budget/time boundary decisions live in `_Run._drive` (see BOUNDARY RULES).

BOUNDARY RULES (one place, easy to change if the brief is clarified):
  * One deadline = started_at + max_seconds, measured on a monotonic clock that
    the caller started before any input was processed.
  * Expired means clock >= deadline. Checked before fetching a turn, before
    dispatch, after approval and after execution. Expiry beats a late success.
  * Every tool turn consumes exactly one call *before* policy evaluation
    (blocked, unknown, malformed, approval-required all count). Approval does
    not consume another.
  * Once calls_used >= max_tool_calls no further turn is consumed: the model is only ASKED whether it is
    exhausted (ScriptedModel.exhausted(), which does not advance it). No turn left -> completed; any turn left
    (even text) -> budget_exceeded. So the Nth call being the last scripted turn completes the run.
  * Tool-turn model output is the tool_call step itself (no extra llm step);
    only text turns produce llm steps.
"""
from __future__ import annotations

import uuid

from . import approval as ap
from contextlib import nullcontext

from .errors import ExecutorLost, ExecutorTimeout, ExecutorUnavailable, RunInterrupted
from .model import TextTurn, TurnContext
from .policy import ALLOWED, BLOCKED, NEEDS_APPROVAL, count_request, decide, snapshot
from .trace import TraceBuilder

MAX_RESULT_CHARS = 1_048_576  # >= the 1 MiB file limit, so a legitimate read is never clipped
# Hard cumulative allowance for retained tool-result payloads, in UTF-8 bytes (see _Run._result).
# This bounds result strings only; step metadata and echoed inputs have their own bounds (task <= 8 MiB).
TRACE_RESULT_BUDGET = 8 * 1024 * 1024
TRACE_CLIPPED_RESULT = 4096  # most a clipped result may still keep, while allowance remains
META_KEYS = {"exit_code", "signal", "truncated", "output_bytes", "command_ms", "timeout_source"}
_NOT_RUN = {
    ap.DECLINED: "Approval declined by the human reviewer; the call was not executed.",
    ap.UNAVAILABLE: "Approval is required but no human approver is available (non-interactive run); the call was not executed.",
    ap.EOF_: "Approval input ended (EOF) without approval; the call was not executed.",
    ap.CANCELLED: "Approval was cancelled; the call was not executed.",
    ap.EXPIRED: "The time budget expired while waiting for approval; the call was not executed.",
    ap.UNREVIEWABLE: "The request is too large to review safely, so it was not approved; the call was not executed.",
}


def _clip(text) -> str:
    text = text if isinstance(text, str) else str(text)
    if len(text) > MAX_RESULT_CHARS:
        return text[:MAX_RESULT_CHARS] + f"\n[truncated {len(text) - MAX_RESULT_CHARS} characters]"
    return text


class _Run:
    def __init__(self, task, policy, model, executor, approver, clock, started_at):
        self.task, self.policy, self.model = task, policy, model
        self.executor, self.approver, self.clock = executor, approver, clock
        self.deadline = started_at + policy.max_seconds
        self.tb = TraceBuilder(clock, started_at)
        self.calls_used = 0
        self.tool_requests = {}  # per-tool request numbers for this run only
        self.reason = ""
        self.result_bytes = 0  # UTF-8 bytes of result payload retained so far

    def expired(self) -> bool:
        return self.clock() >= self.deadline

    def remaining(self) -> float:
        return max(0.0, self.deadline - self.clock())

    def _result(self, call_id, text, ok, executed, meta=None, **extra):
        """Record one tool_result. Retained payload bytes never exceed TRACE_RESULT_BUDGET in total:
        results that fit are kept whole; once the allowance runs short a result keeps at most
        TRACE_CLIPPED_RESULT bytes of what is left, and an exhausted allowance keeps ''. Every clipped
        result says so (trace_clipped, trace_clip_reason, original_bytes, retained_bytes)."""
        text = _clip(text)
        raw = text.encode("utf-8", "replace")
        left = TRACE_RESULT_BUDGET - self.result_bytes
        if len(raw) > left:
            keep = raw[: min(left, TRACE_CLIPPED_RESULT)]
            text = keep.decode("utf-8", "ignore")  # never splits a character
            extra.update(trace_clipped=True, trace_clip_reason="aggregate_result_budget",
                         original_bytes=len(raw), retained_bytes=len(text.encode("utf-8")))
        self.result_bytes += len(text.encode("utf-8")) if extra.get("trace_clipped") else len(raw)
        fields = {k: v for k, v in (meta or {}).items() if k in META_KEYS}
        self.tb.add("tool_result", result=text, call_id=call_id, ok=ok, executed=executed, **fields, **extra)

    def _drive(self) -> str:
        if self.expired():
            self.reason = "time budget exhausted before start"
            return "budget_exceeded"
        self.executor.start(uuid.uuid4().hex, self.remaining())
        if not self.expired():
            self.executor.seed(self.task.files, self.remaining())
        if self.expired():
            self.reason = "time budget exhausted during startup"
            return "budget_exceeded"
        last = None
        while True:
            if self.expired():
                self.reason = "time budget exhausted"
                return "budget_exceeded"
            if self.calls_used >= self.policy.max_tool_calls:
                # Tie-break without consuming a turn or asking the model for another one.
                exhausted = getattr(self.model, "exhausted", None)
                if callable(exhausted) and exhausted():
                    self.reason = "script exhausted"
                    return "completed"
                self.reason = f"max_tool_calls ({self.policy.max_tool_calls}) reached with turns remaining"
                return "budget_exceeded"
            turn = self.model.next_turn(
                TurnContext(last, self.remaining(), self.calls_used, self.policy.max_tool_calls - self.calls_used)
            )
            if self.expired():
                self.reason = "time budget exhausted"
                return "budget_exceeded"
            if turn is None:
                self.reason = "script exhausted"
                return "completed"
            if isinstance(turn, TextTurn):
                self.tb.add("llm", output=turn.text)
                continue

            self.calls_used += 1
            cid = self.calls_used
            self.tb.add("tool_call", tool=turn.name, args=turn.args, call_id=cid, model_output=turn.raw)
            number = count_request(self.tool_requests, turn.name)
            d = decide(self.policy, turn.name, turn.args, turn.malformed, number)
            limit = dict(self.policy.max_calls).get(turn.name) if number is not None else None
            usage = {} if limit is None else {"tool_calls_used": number, "tool_call_limit": limit}
            self.tb.add(
                "policy_decision", decision=d.decision, reason=d.reason, rule_id=d.rule_id,
                call_id=cid, calls_used=self.calls_used, **usage,
            )
            if d.decision == BLOCKED:
                last = f"Blocked by policy [{d.rule_id}]: {d.reason}"
                self._result(cid, last, False, False)
                continue

            inv = d.invocation
            if d.decision == NEEDS_APPROVAL:
                fp = inv.fingerprint()
                asked_at = self.clock()
                try:
                    outcome = self.approver.request(ap.ApprovalRequest(cid, inv, fp, self.remaining()))
                except Exception:
                    outcome = ap.UNAVAILABLE
                except (KeyboardInterrupt, RunInterrupted):
                    # Stop requested while a human was being asked: nothing was approved, nothing ran.
                    self.tb.add("approval", outcome=ap.CANCELLED, call_id=cid, fingerprint=fp,
                                approval_wait_ms=int((self.clock() - asked_at) * 1000))
                    self._result(cid, _NOT_RUN[ap.CANCELLED], False, False, execution="not_started", interrupted=True)
                    raise
                if outcome not in ap.OUTCOMES:
                    outcome = ap.DECLINED
                if self.expired():
                    outcome = ap.EXPIRED  # a late "yes" never authorizes
                detail = getattr(self.approver, "last_detail", None)
                extra = {"detail": detail[:120]} if isinstance(detail, str) and detail else {}
                self.tb.add("approval", outcome=outcome, call_id=cid, fingerprint=fp,
                            approval_wait_ms=int((self.clock() - asked_at) * 1000), **extra)
                if outcome != ap.APPROVED:
                    last = _NOT_RUN[outcome]
                    self._result(cid, last, False, False)
                    if outcome == ap.CANCELLED:
                        self.reason = "approval cancelled by operator"
                        return "stopped"
                    continue
            elif d.decision != ALLOWED:  # defensive: unknown decision value never dispatches
                last = "Blocked: internal policy error."
                self._result(cid, last, False, False)
                continue

            if self.expired():
                self._result(cid, "Not executed: time budget exhausted before dispatch.", False, False)
                self.reason = "time budget exhausted before dispatch"
                return "budget_exceeded"
            try:
                outcome = self.executor.invoke(inv, self.remaining())
            except (KeyboardInterrupt, RunInterrupted):
                # Interrupted in flight. Only the backend knows whether the call had begun; never claim
                # "not executed" unless it says so. No rollback is attempted or promised.
                state = getattr(self.executor, "dispatch_state", "uncertain")
                started = state != "not_started"
                self._result(cid, "Interrupted: the run was stopped while this call was in flight. "
                             + ("It may or may not have run; its effects are unknown and were not rolled back."
                                if started else "It had not been started."),
                             False, started, execution="uncertain" if started else "not_started", interrupted=True)
                raise
            except ExecutorTimeout as exc:
                started = getattr(self.executor, "dispatch_state", "uncertain") != "not_started"
                note = ("Not completed: the time budget expired during execution." if started
                        else "Not started: the time budget expired before the call could be dispatched.")
                self._result(cid, (exc.detail + "\n" if exc.detail else "") + note, False, started, exc.meta,
                             after_deadline=True, **({} if started else {"execution": "not_started"}))
                self.reason = "time budget exhausted during execution"
                return "budget_exceeded"
            if not hasattr(outcome, "ok") or not hasattr(outcome, "text"):
                raise ExecutorLost("executor returned an invalid result")
            late = self.expired()
            extra = {"after_deadline": True} if late else {}
            self._result(cid, outcome.text, bool(outcome.ok), bool(getattr(outcome, "executed", True)),
                         getattr(outcome, "meta", None), **extra)
            last = _clip(outcome.text)
            if late:
                self.reason = "time budget exhausted during execution"
                return "budget_exceeded"


def _interrupt_name(exc) -> str:
    import signal
    num = getattr(exc, "signum", None)
    if num:
        try:
            return signal.Signals(num).name
        except ValueError:
            return f"signal {num}"
    return "SIGINT"


def run_agent(*, task, policy, model, executor, approver, clock, started_at: float, guard=None) -> dict:
    """Run one agent. Never raises for tool/policy problems; always returns a trace dict.

    `guard` (optional, see interrupts.InterruptGuard) defers further stop requests while the minimum
    critical cleanup runs, so a second Ctrl-C/SIGTERM cannot leave a container or a half trace behind."""
    run = _Run(task, policy, model, executor, approver, clock, started_at)
    critical = guard.critical if guard else nullcontext
    status = "error"
    interrupted_by = None
    try:
        status = run._drive()
    except (KeyboardInterrupt, RunInterrupted) as exc:
        with critical():
            interrupted_by = _interrupt_name(exc)
            status, run.reason = "stopped", f"interrupted by {interrupted_by}"
            run.tb.add("stop", message=run.reason)
    except ExecutorTimeout:
        status, run.reason = "budget_exceeded", "time budget exhausted during sandbox startup"
        run.tb.add("stop", message=run.reason)
    except (ExecutorUnavailable, ExecutorLost) as exc:
        run.reason = str(exc)[:300]
        run.tb.add("error", stage="executor", message=run.reason)
    except Exception as exc:  # noqa: BLE001 - never leak tracebacks or host detail
        run.reason = f"internal error ({type(exc).__name__})"
        run.tb.add("error", stage="internal", message=run.reason)
    finally:
        with critical():
            try:
                executor.close()
            except Exception as exc:  # noqa: BLE001
                earlier = run.reason
                status = "error"
                run.reason = f"cleanup failed ({type(exc).__name__}); containment not guaranteed"
                if earlier:
                    run.reason += f"; earlier: {earlier}"[:300]
                run.tb.add("error", stage="cleanup", message=run.reason)
    describe = getattr(executor, "describe", None)
    sandbox = None
    if callable(describe):
        try:
            sandbox = describe()
        except Exception:  # noqa: BLE001
            sandbox = None
    return {
        "status": status,
        "stop_reason": run.reason,
        "task": task.task,
        "calls_used": run.calls_used,
        "max_tool_calls": policy.max_tool_calls,
        "max_seconds": policy.max_seconds,
        "elapsed_ms": run.tb.elapsed_ms(),
        "executor": {"name": getattr(executor, "name", "unknown"), "simulated": bool(getattr(executor, "simulated", False))},
        "sandbox": sandbox,
        "interrupt": ({"by": interrupted_by, "stop_requests": max(guard.count if guard else 1, 1)}
                      if interrupted_by or (guard and guard.count) else None),
        "warnings": list(policy.warnings),
        "policy": snapshot(policy),
        "steps": run.tb.steps,
    }
