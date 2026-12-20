"""Trace construction and atomic output."""
from __future__ import annotations

import json
import os
import tempfile

STATUSES = ("completed", "budget_exceeded", "stopped", "error")


class TraceBuilder:
    """Append-only, consecutively numbered steps. One per run."""

    def __init__(self, clock, started_at: float):
        self._clock = clock
        self._started = started_at
        self.steps: list = []

    def elapsed_ms(self) -> int:
        return max(0, int((self._clock() - self._started) * 1000))

    def add(self, type_: str, **fields) -> dict:
        step = {"step": len(self.steps) + 1, "type": type_, **fields, "elapsed_ms": self.elapsed_ms()}
        self.steps.append(step)
        return step


def error_trace(stage: str, message: str, elapsed_ms: int = 0) -> dict:
    return {
        "status": "error",
        "stop_reason": f"{stage}: {message}",
        "steps": [{"step": 1, "type": "error", "stage": stage, "message": message, "elapsed_ms": elapsed_ms}],
    }


class OutputPathError(Exception):
    pass


def check_output_path(out: str, protected: list) -> None:
    """Fail early on an unusable --out, and never alias an input file."""
    absout = os.path.abspath(out)
    if os.path.isdir(absout):
        raise OutputPathError("--out is a directory")
    parent = os.path.dirname(absout)
    if not os.path.isdir(parent) or not os.access(parent, os.W_OK | os.X_OK):
        raise OutputPathError("--out directory does not exist or is not writable")
    for other in protected:
        try:
            if os.path.exists(absout) and os.path.samefile(absout, other):
                raise OutputPathError("--out refers to an input file; refusing to overwrite it")
        except OSError:
            pass
        if os.path.realpath(absout) == os.path.realpath(other):
            raise OutputPathError("--out refers to an input file; refusing to overwrite it")


def write_json_atomic(path: str, obj) -> None:
    absout = os.path.abspath(path)
    fd, tmp = tempfile.mkstemp(prefix=".agentbox-", suffix=".tmp", dir=os.path.dirname(absout))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=2, allow_nan=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        # mkstemp creates the file 0600; it is deliberately NOT widened. Git records only the executable bit, so a
        # 0600 trace is committed and shared like any other file; a reader who needs more can chmod it themselves.
        os.replace(tmp, absout)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
