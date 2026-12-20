"""Executor boundary: the only place tools touch anything.

The production executor is DockerExecutor (sandbox.py); UnavailableExecutor below is a fail-closed stand-in that
never runs anything. Tests inject their own recording double directly into run_agent(); there is deliberately no
flag, env var or fallback in production code that selects a fake executor.

Contract for a backend:
  start/seed/invoke receive the remaining seconds and must enforce them.
  Ordinary tool failures -> return ToolOutcome(ok=False, ...).
  Infrastructure loss    -> raise ExecutorLost (message must be sanitized).
  close() is idempotent, always called, and must remove everything it created.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Protocol

from .errors import ExecutorUnavailable
from .policy import Invocation


@dataclass(frozen=True)
class ToolOutcome:
    ok: bool
    text: str
    executed: bool = True  # False: the backend declined to run it (nothing started)
    meta: dict | None = None  # small trusted fields for the trace (exit_code, signal, truncated, ...)


class Executor(Protocol):
    name: str
    simulated: bool

    def start(self, run_id: str, timeout_s: float) -> None: ...
    def seed(self, files: Mapping[str, str], timeout_s: float) -> None: ...
    def invoke(self, invocation: Invocation, timeout_s: float) -> ToolOutcome: ...
    def close(self) -> None: ...
    # Optional: describe() -> dict | None, sanitized facts for the trace.


class UnavailableExecutor:
    """Fail-closed production executor until the Docker backend exists."""

    name = "unavailable"
    simulated = False

    def start(self, run_id: str, timeout_s: float) -> None:
        raise ExecutorUnavailable(
            "sandbox backend unavailable: the Docker executor is not implemented yet, "
            "and AgentBox never runs agent tools on the host; no tools were executed"
        )

    def seed(self, files, timeout_s: float) -> None:
        raise ExecutorUnavailable("sandbox backend unavailable")

    def invoke(self, invocation, timeout_s: float) -> ToolOutcome:
        raise ExecutorUnavailable("sandbox backend unavailable")

    def close(self) -> None:
        return None
