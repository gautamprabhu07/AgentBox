"""Exception types shared across the package."""


class RunInterrupted(BaseException):
    """The operator (or the system) asked the run to stop: SIGINT/SIGTERM/SIGHUP.

    A BaseException on purpose: it must unwind through `except Exception` handlers (tool failures,
    approver errors) up to the controller, which records it as status 'stopped' and cleans up."""

    def __init__(self, signum: int | None = None):
        super().__init__(signum)
        self.signum = signum


class InputError(ValueError):
    """Task, policy or CLI input is invalid (message is safe to show)."""


class ExecutorUnavailable(RuntimeError):
    """No sandbox backend can run tools (fail closed)."""


class ExecutorTimeout(RuntimeError):
    """The run's deadline expired while the backend was working (maps to budget_exceeded).

    `detail` carries any partial, already-sanitized command output; `meta` small trusted fields."""

    def __init__(self, message: str = "", detail: str = "", meta: dict | None = None):
        super().__init__(message)
        self.detail = detail
        self.meta = meta or {}


class ExecutorLost(RuntimeError):
    """The sandbox backend failed mid-run (infrastructure loss, not a tool failure)."""
