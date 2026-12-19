"""Command line interface. Paths are relative to the caller's cwd."""
from __future__ import annotations

import argparse
import sys
import time

from .controller import run_agent
from .errors import InputError, RunInterrupted
from .interrupts import InterruptGuard
from .sandbox import DockerExecutor
from .terminal import TerminalApprover
from .loader import load_policy, load_task
from .model import ScriptedModel
from .trace import OutputPathError, check_output_path, error_trace, write_json_atomic

EXIT_OK, EXIT_RUN_ERROR, EXIT_USAGE, EXIT_NOT_IMPLEMENTED, EXIT_INTERRUPTED = 0, 1, 2, 3, 130


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agentbox", description="AgentBox: run and control scripted AI agents under policy.")
    sub = p.add_subparsers(dest="command", required=True, metavar="{run,redteam}")
    r = sub.add_parser("run", help="run one task under a policy and write a trace")
    r.add_argument("--task", required=True, help="task.json")
    r.add_argument("--policy", required=True, help="policy.yaml")
    r.add_argument("--out", required=True, help="trace.json to write")
    t = sub.add_parser("redteam", help="run every attack in a directory (not implemented yet)")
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
    try:
        return _run(args, clock, started, guard, executor_factory, approver_factory)
    except RunInterrupted:  # a stop request before the run proper began: nothing to clean up
        trace = {"status": "stopped", "stop_reason": f"interrupted by {guard.signal_name} before the run started",
                 "steps": [{"step": 1, "type": "stop", "message": "interrupted before start", "elapsed_ms": 0}]}
        with guard.critical():
            _emit(args.out, trace)
        return guard.exit_code()
    finally:
        guard.restore()


def _run(args, clock, started, guard, executor_factory, approver_factory) -> int:
    try:
        check_output_path(args.out, [args.task, args.policy])
    except OutputPathError as exc:
        print(f"agentbox: {exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        policy = load_policy(args.policy)
        task = load_task(args.task)
    except InputError as exc:
        trace = error_trace("input", str(exc), int((clock() - started) * 1000))
        print(f"agentbox: {exc}", file=sys.stderr)
        return EXIT_RUN_ERROR if _emit(args.out, trace) else EXIT_USAGE
    # Approval is only ever asked on a real foreground terminal; otherwise the call is not executed.
    trace = run_agent(
        task=task, policy=policy, model=ScriptedModel(task.script),
        executor=executor_factory(), approver=approver_factory(),
        clock=clock, started_at=started, guard=guard,
    )
    with guard.critical():  # finalize the trace even if more stop requests arrive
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


def cmd_redteam(args) -> int:
    print(
        "agentbox: redteam is not implemented yet; no results were produced and --out was not touched.",
        file=sys.stderr,
    )
    return EXIT_NOT_IMPLEMENTED


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "run":
        return cmd_run(args)
    return cmd_redteam(args)
