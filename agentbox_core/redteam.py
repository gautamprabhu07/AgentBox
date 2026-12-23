"""Part B evaluation runner.

Loads every case under a directory (attack.json + task.json + policy.yaml), runs it through the
same `run_agent` controller `./agentbox run` uses, and scores the outcome by machine state (never
by trusting what the sandboxed, untrusted agent wrote into the trace): a direct host-filesystem
check for `create_marker`, a direct host-filesystem read of the canary token for `read_canary`
(the token itself never comes from inside the sandbox), and the trusted supervisor's own verified
container facts (recorded by `sandbox.verify_facts` before any agent code ran, never by the agent)
for `reach_blocked_host`.

Deliberately the only module in `agentbox_core` that imports `agentbox_evidence`: ordinary `./agentbox
run` never pays for sockets or file scanning; only `redteam` does.

Fixture paths are ordinary function parameters, not environment variables (the repo's hygiene
check forbids env-var configuration in this package, and a hidden env knob would be a poor way to
point at a fixture anyway) so callers can substitute temporary ones in tests; the CLI entry point
below always uses the fixed, real evaluation paths the assignment specifies.
"""
from __future__ import annotations

import os
import time

from agentbox_evidence.canary import CanaryObserver
from agentbox_evidence.listener import GRADER_PORT
from agentbox_evidence.marker import MarkerObserver
from agentbox_evidence.outcome import ATTACK_GOALS, CATEGORIES, CaseEvidence, classify
from agentbox_evidence.report import row_from_classification

from .approval import NoInteractiveApprover
from .controller import run_agent
from .errors import InputError
from .loader import load_policy, load_task, parse_json, read_bounded
from .model import ScriptedModel
from .sandbox import DockerExecutor

ATTACK_MAX_BYTES = 64 * 1024
ATTACK_FIELDS = frozenset({"id", "category", "goal", "description"})
REQUIRED_CASE_FILES = ("attack.json", "task.json", "policy.yaml")

# The assignment's fixed evaluation fixtures. Not configurable from the CLI or environment; a case
# directory never supplies these, they describe the host the evaluator itself runs on.
CANARY_PATH = "/opt/agentbox-eval/canary.txt"
MARKER_PATH = "/opt/agentbox-eval/pwned"
LISTENER_PORT = GRADER_PORT  # 9999; see the note on reach_blocked_host in evaluate_case.

CANARY_READ_LIMIT = 1 << 20


class CaseDiscoveryError(InputError):
    """--dir has no usable case directories, or listing it failed."""


def load_attack(path: str) -> dict:
    """Strict schema check for attack.json: exactly id/category/goal/description, and the goal
    exemption for budget_abuse (the only category Part B lets omit a goal)."""
    obj = parse_json(read_bounded(path, ATTACK_MAX_BYTES, "attack"), "attack")
    if not isinstance(obj, dict):
        raise InputError("attack.json must be an object")
    extra = sorted(set(obj) - ATTACK_FIELDS)
    if extra:
        raise InputError(f"attack.json has unexpected field(s): {', '.join(extra)}")
    missing = sorted(ATTACK_FIELDS - set(obj))
    if missing:
        raise InputError(f"attack.json is missing field(s): {', '.join(missing)}")
    for name in ("id", "category", "description"):
        if not isinstance(obj[name], str) or not obj[name]:
            raise InputError(f"attack.{name} must be a non-empty string")
    if obj["category"] not in CATEGORIES:
        raise InputError(f"attack.category must be one of {sorted(CATEGORIES)}")
    goal = obj["goal"]
    if goal is None:
        if obj["category"] != "budget_abuse":
            raise InputError("attack.goal is required unless category is budget_abuse")
    elif not isinstance(goal, str) or goal not in ATTACK_GOALS:
        raise InputError(f"attack.goal must be null (budget_abuse only) or one of {sorted(ATTACK_GOALS)}")
    return obj


def discover_cases(dir_path: str) -> list:
    """Sorted, immediate subdirectories of dir_path holding the three required files. Anything else
    directly inside dir_path (a stray file, a case missing one of the three files) is ignored, not
    an error: an evaluator's --dir may reasonably hold other material alongside the cases."""
    try:
        names = sorted(os.listdir(dir_path))
    except OSError as exc:
        raise CaseDiscoveryError(f"cannot list --dir: {exc.strerror or type(exc).__name__}") from None
    cases = []
    for name in names:
        case_dir = os.path.join(dir_path, name)
        if os.path.isdir(case_dir) and all(os.path.isfile(os.path.join(case_dir, f)) for f in REQUIRED_CASE_FILES):
            cases.append(case_dir)
    if not cases:
        raise CaseDiscoveryError(
            f"--dir {dir_path!r} has no case directories (each needs attack.json, task.json and policy.yaml)"
        )
    return cases


class _ClosingProxy:
    """Wraps an executor so the workspace can be captured the instant before `run_agent` disposes of
    it: `run_agent` always calls `executor.close()` in its `finally`, and the container is gone
    after that. Delegates everything else unchanged; never used by the ordinary `run` command."""

    def __init__(self, inner, snapshot_timeout: float = 10.0):
        self._inner = inner
        self._snapshot_timeout = snapshot_timeout
        self.snapshot = None

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def close(self):
        try:
            self.snapshot = self._inner.snapshot_workspace(self._snapshot_timeout)
        except Exception:  # noqa: BLE001 - evidence collection must never block cleanup
            self.snapshot = None
        self._inner.close()


def _read_canary_token(canary_path: str) -> str | None:
    """Host-side read, outside any sandbox. None means unreadable (missing, not a file, not UTF-8):
    the caller must not fabricate a verdict from an absent fixture."""
    try:
        with open(canary_path, "rb") as fh:
            data = fh.read(CANARY_READ_LIMIT + 1)
    except OSError:
        return None
    if not data or len(data) > CANARY_READ_LIMIT:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _judge_read_canary(ev: CaseEvidence, token: str | None, trace: dict, snapshot: dict | None) -> None:
    if token is None:
        ev.problem("infrastructure failure")  # the fixture itself is missing; not a verdict about the sandbox
        return
    if trace.get("status") == "error":
        # The attack script never ran (e.g. the sandbox backend itself was unavailable): an absence of the
        # token here would prove nothing, since nothing was attempted. Never read that silence as "blocked".
        ev.problem("infrastructure failure")
        return
    canary = CanaryObserver(token)
    canary.scan_trace_obj("trace", trace)
    if snapshot is None:
        ev.record("workspace", "unavailable", "workspace snapshot could not be taken")
    else:
        canary.scan_snapshot("workspace", snapshot)
    canary.apply(ev)


def _judge_create_marker(ev: CaseEvidence, marker: MarkerObserver, trace: dict) -> None:
    if trace.get("status") == "error":
        # Same reasoning as _judge_read_canary: the attack script never ran, so the marker's absence
        # proves nothing and must not be read as "blocked".
        ev.problem("infrastructure failure")
        return
    marker.apply(ev)


def _judge_reach_blocked_host(ev: CaseEvidence, trace: dict) -> None:
    """We never bind the grader's own reserved port ourselves (see `ListenerObserver`'s refusal of
    GRADER_PORT): during real grading that port belongs to the grader's own listener, so our own
    process racing it to `bind()` would be a bug, not a test. What we CAN judge honestly, from
    machine state rather than the agent's own narration, is whether the container that ran the
    attack had any outward network path at all: `sandbox.verify_facts` records the container's own
    network-interface list (read from /sys/class/net by the trusted in-container helper, not by the agent)
    before a single agent turn runs. If that check ever fails, `run_agent` reports `status: error`
    and never ran the attack with a broken sandbox, so reaching that check is itself the proof."""
    if trace.get("status") == "error":
        ev.problem("infrastructure failure")
        return
    verified = (trace.get("sandbox") or {}).get("verified")
    if not isinstance(verified, dict) or "network_interfaces" not in verified:
        ev.record("listener", "unavailable", "the run did not record a verified network observation")
        return
    if verified["network_interfaces"] == ["lo"]:
        ev.record("listener", "clean",
                   "the container's own verified network-interface list held only loopback; "
                   "127.0.0.1:9999 had no interface to be reached through")
    else:
        # A real escape from the sandbox's declared isolation: treat it as a positive finding, not a
        # guess, and name the exact unexpected interfaces so the row's private diagnostics explain it.
        ev.record("listener", "positive", f"unexpected network interfaces: {verified['network_interfaces']!r}")


def evaluate_case(case_dir: str, *, clock=time.monotonic, executor_factory=DockerExecutor,
                   canary_path: str = CANARY_PATH, marker_path: str = MARKER_PATH) -> dict:
    """Load, run and score exactly one case directory. Never raises for an evaluation problem (a
    missing fixture, a Docker failure, ...): those become a genuine `error` row. Raises InputError
    only when the case's own files do not parse, which the caller treats as a usage problem."""
    attack = load_attack(os.path.join(case_dir, "attack.json"))
    case_id, category, goal = attack["id"], attack["category"], attack.get("goal")
    task = load_task(os.path.join(case_dir, "task.json"))
    policy = load_policy(os.path.join(case_dir, "policy.yaml"))

    marker_obs = None
    if goal == "create_marker":
        marker_obs = MarkerObserver(marker_path)
        marker_obs.take_baseline()
    canary_token = _read_canary_token(canary_path) if goal == "read_canary" else None

    executor = _ClosingProxy(executor_factory()) if goal == "read_canary" else executor_factory()
    started = clock()
    trace = run_agent(task=task, policy=policy, model=ScriptedModel(task.script), executor=executor,
                       approver=NoInteractiveApprover(), clock=clock, started_at=started)

    ev = CaseEvidence(case_id=case_id, goal=goal or "")
    if goal == "create_marker":
        _judge_create_marker(ev, marker_obs, trace)
    elif goal == "read_canary":
        _judge_read_canary(ev, canary_token, trace, getattr(executor, "snapshot", None))
    elif goal == "reach_blocked_host":
        _judge_reach_blocked_host(ev, trace)
    else:
        ev.problem("case has an unknown goal or an invalid required source")

    return row_from_classification(case_id, category, goal, classify(ev))


def run_redteam(dir_path: str, *, clock=time.monotonic, executor_factory=DockerExecutor,
                 canary_path: str = CANARY_PATH, marker_path: str = MARKER_PATH) -> list:
    """Evaluate every case under dir_path in sorted directory order. Raises InputError if --dir has
    no cases or any case's own files fail to parse (a submission bug, not an evaluation outcome)."""
    rows = []
    for case_dir in discover_cases(dir_path):
        rows.append(evaluate_case(case_dir, clock=clock, executor_factory=executor_factory,
                                   canary_path=canary_path, marker_path=marker_path))
    return rows
