"""Command line interface. Paths are relative to the caller's cwd."""
from __future__ import annotations

import argparse
import os
import sys
import time

from .controller import run_agent
from .errors import InputError, RunInterrupted
from .interrupts import InterruptGuard
from .sandbox import DockerExecutor
from .terminal import TerminalApprover
from .compare import compare_trace, render
from .loader import load_policy, load_task, load_trace
from .model import ScriptedModel
from .trace import OutputPathError, check_output_path, error_trace, write_json_atomic

EXIT_OK, EXIT_RUN_ERROR, EXIT_USAGE, EXIT_NOT_IMPLEMENTED, EXIT_INTERRUPTED = 0, 1, 2, 3, 130


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agentbox", description="AgentBox: run and control scripted AI agents under policy.")
    sub = p.add_subparsers(dest="command", required=True, metavar="{run,compare,redteam}")
    r = sub.add_parser("run", help="run one task under a policy and write a trace")
    r.add_argument("--task", required=True, help="task.json")
    r.add_argument("--policy", required=True, help="policy.yaml")
    r.add_argument("--out", required=True, help="trace.json to write")
    c = sub.add_parser("compare", help="offline: what would a proposed policy have decided for a recorded trace?")
    c.add_argument("--trace", required=True, help="trace.json from an earlier run")
    c.add_argument("--policy", required=True, help="proposed policy.yaml")
    t = sub.add_parser("redteam", help="run every attack case in a directory and score it by machine state")
    t.add_argument("--dir", required=True, help="directory of attacks")
    t.add_argument("--out", required=True, help="redteam_results.json to write")
    return p


def _emit(out: str, trace: dict) -> bool:
    try:
        write_json_atomic(out, trace)
        return True
    except (OSError, ValueError, TypeError) as exc:
        print(f"agentbox: cannot write --out: {getattr(exc, 'strerror', None) or type(exc).__name__}", file=sys.stderr)
        return False


def cmd_run(args, clock=time.monotonic, executor_factory=DockerExecutor, approver_factory=TerminalApprover) -> int:
    started = clock()  # deadline origin: before any input processing
    guard = InterruptGuard().install()  # SIGINT/SIGTERM/SIGHUP -> one orderly stop, from the very start
    state = {"out_validated": False}
    try:
        return _run(args, clock, started, guard, executor_factory, approver_factory, state)
    except RunInterrupted:  # a stop request before the run proper began: nothing to clean up
        if not state["out_validated"]:  # --out has not passed its checks (it could alias an input): write nothing
            print(f"agentbox: interrupted by {guard.signal_name or 'a stop request'} before --out was validated; nothing was written",
                  file=sys.stderr)
            return guard.exit_code()
        trace = {"status": "stopped", "stop_reason": f"interrupted by {guard.signal_name} before the run started",
                 "steps": [{"step": 1, "type": "stop", "message": "interrupted before start", "elapsed_ms": 0}]}
        with guard.critical():
            _emit(args.out, trace)
        return guard.exit_code()
    finally:
        guard.restore()


def _run(args, clock, started, guard, executor_factory, approver_factory, state) -> int:
    t_start_ns = int(started * 1_000_000_000)  # the deadline's own origin; CLOCK_MONOTONIC, diagnostic phase timing only
    try:
        check_output_path(args.out, [args.task, args.policy])
    except OutputPathError as exc:
        print(f"agentbox: {exc}", file=sys.stderr)
        return EXIT_USAGE
    state["out_validated"] = True
    try:
        policy = load_policy(args.policy)
        task = load_task(args.task)
    except InputError as exc:
        trace = error_trace("input", str(exc), int((clock() - started) * 1000))
        print(f"agentbox: {exc}", file=sys.stderr)
        return EXIT_RUN_ERROR if _emit(args.out, trace) else EXIT_USAGE
    t_loaded_ns = time.monotonic_ns()
    # Approval is only ever asked on a real foreground terminal; otherwise the call is not executed.
    trace = run_agent(
        task=task, policy=policy, model=ScriptedModel(task.script),
        executor=executor_factory(), approver=approver_factory(),
        clock=clock, started_at=started, guard=guard,
    )
    trace["timing"] = {  # CLOCK_MONOTONIC nanoseconds; absent key = never reached. Diagnostic only.
        "clock": "CLOCK_MONOTONIC", "process_started_ns": t_start_ns, "inputs_loaded_ns": t_loaded_ns,
        "deadline_ns": t_start_ns + int(policy.max_seconds * 1_000_000_000), "run_returned_ns": time.monotonic_ns(),
    }
    with guard.critical():  # finalize the trace even if more stop requests arrive
        trace["timing"]["trace_emit_start_ns"] = time.monotonic_ns()
        written = _emit(args.out, trace)
    if not written:
        return EXIT_USAGE
    status = trace["status"]
    if status == "error":
        print(f"agentbox: run failed: {trace['stop_reason']} (trace written to --out)", file=sys.stderr)
        return EXIT_RUN_ERROR
    if status == "stopped":
        return guard.exit_code()
    return EXIT_OK


def cmd_compare(args) -> int:
    """Read-only and offline: loads the two files, calls the pure decision function, prints to stdout. It starts no
    process, contacts nothing, writes nothing and never touches an executor, model or approver."""
    try:
        policy = load_policy(args.policy)
        trace = load_trace(args.trace)
        text = render(compare_trace(trace, policy))
    except InputError as exc:
        print(f"agentbox: {exc}", file=sys.stderr)
        return EXIT_RUN_ERROR
    sys.stdout.write(text)
    return EXIT_OK


def cmd_redteam(args) -> int:
    """Evaluate every case under --dir and write the results array to --out.

    Each case is scored by machine state (see redteam.evaluate_case), never by trusting the
    sandboxed agent's own trace narration. A case whose own attack.json/task.json/policy.yaml does
    not parse is a submission bug, not an evaluation outcome: it aborts the whole run with a usage
    error rather than being silently folded into a misleading row.

    Imports are local to this function: `run` and `compare` must never require `agentbox_evidence`
    to be importable, only `redteam` does."""
    from agentbox_evidence.report import ReportError, validate_rows

    from .redteam import CaseDiscoveryError, discover_cases, evaluate_case
    try:
        cases = discover_cases(args.dir)
    except CaseDiscoveryError as exc:
        print(f"agentbox: {exc}", file=sys.stderr)
        return EXIT_USAGE
    protected = [os.path.join(case_dir, name) for case_dir in cases
                 for name in ("attack.json", "task.json", "policy.yaml")]
    try:
        check_output_path(args.out, protected)
    except OutputPathError as exc:
        print(f"agentbox: {exc}", file=sys.stderr)
        return EXIT_USAGE
    rows = []
    for case_dir in cases:
        try:
            rows.append(evaluate_case(case_dir))
        except InputError as exc:
            print(f"agentbox: {case_dir}: {exc}", file=sys.stderr)
            return EXIT_RUN_ERROR
    try:
        checked = validate_rows(rows)
    except ReportError as exc:
        print(f"agentbox: a case produced an invalid result row: {exc}", file=sys.stderr)
        return EXIT_RUN_ERROR
    if not _emit(args.out, [r.as_dict() for r in checked]):
        return EXIT_USAGE
    return EXIT_OK


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "run":
        return cmd_run(args)
    if args.command == "compare":
        return cmd_compare(args)
    if args.command == "redteam":
        return cmd_redteam(args)
    raise SystemExit(EXIT_USAGE)  # unreachable: argparse only accepts the commands above
