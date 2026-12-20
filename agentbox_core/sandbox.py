"""Real executor: one hardened, disposable Docker container per run.

Lifecycle: create (pulls disabled) -> start inert PID 1 -> inspect -> in-container
preflight -> only then seed -> tools -> close (remove exactly this container).
Everything that touches workspace files runs in the trusted helper inside the
container (sandbox_image/helper.py); the host never materializes workspace files.
"""
from __future__ import annotations

import json
import os
import re
import time

from .dockerio import Handoff, HelperProtocolError, Allowance, DockerCli, OutputLimit
from .errors import ExecutorLost, ExecutorTimeout, ExecutorUnavailable
from .executor import ToolOutcome

UID = GID = 10001
LIMITS = {"memory_bytes": 256 * 1024 * 1024, "cpus": 0.5, "pids": 32,
          "work_bytes": 32 * 1024 * 1024, "tmp_bytes": 8 * 1024 * 1024, "nofile": 256}
IMAGE_ID_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), ".agentbox", "image-id")
HELPER = ["/usr/local/bin/python3", "-I", "-S", "/opt/agentbox/helper.py"]
RUN_ID = re.compile(r"[0-9a-f]{32}")
FULL_ID = re.compile(r"[0-9a-f]{64}")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
SEED_BATCH_BYTES = 4 * 1024 * 1024
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
# The supervisor gets the FULL remaining time (a command that would finish before the deadline is never
# cut short). The host watchdog allows a one-off grace after the deadline so the supervisor can kill the
# command, drain it and ANSWER; it is not a per-command budget, because the run ends at the first timeout.
# Measured reply transit through `docker exec` (helper reply -> host) was 0.03-0.43 s over 7 observed answers, and
# one 0.75 s watchdog expiry occurred under load, so the grace is 1.5 s. Agent work still stops at the
# supervisor's kill (about the deadline); the grace only bounds how long the host waits for the answer.
WATCHDOG_GRACE_S = 1.5
MAX_DRAIN_MIB = 64
# One shared allowance for the whole teardown (remove + confirm). A stalled daemon can therefore delay exit by
# at most this long after the run ended; if removal cannot be confirmed the run reports an error instead.
CLEANUP_SECONDS = 10.0
SAFE_ENV_KEYS = {"PATH", "HOME", "LANG", "GPG_KEY", "PYTHON_VERSION", "PYTHON_SHA256", "PYTHONDONTWRITEBYTECODE",
                 "PYTHONUNBUFFERED", "HOSTNAME", "TERM"}
# Behavioral self-test done inside the container before agent data enters (see confine.self_test).
EXPECTED_CONFINEMENT = {
    "fork": "EPERM", "thread": "refused", "socket": "EPERM", "socketpair": "EPERM", "kill_other_pid": "EPERM",
    "kill_all": "EPERM", "ptrace": "EPERM", "kill_self_signal0": "allowed", "getpid": "allowed",
}
SYSTEM_MOUNT_PREFIXES = ("/proc", "/sys", "/dev")
SYSTEM_MOUNTS = {"/", "/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/work", "/tmp"}
LABEL = "org.agentbox.run"


def create_args(name: str, run_id: str, image_id: str) -> list:
    """The complete, fixed `docker create` argv. Nothing here comes from a task or policy."""
    return [
        "create", "--pull=never", "--name", name, "--label", f"{LABEL}={run_id}", "--label", "org.agentbox.sandbox=1",
        "--user", f"{UID}:{GID}", "--network", "none", "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--ipc", "private",
        "--memory", str(LIMITS["memory_bytes"]), "--memory-swap", str(LIMITS["memory_bytes"]),
        "--cpus", str(LIMITS["cpus"]), "--pids-limit", str(LIMITS["pids"]),
        "--ulimit", f"nofile={LIMITS['nofile']}:{LIMITS['nofile']}", "--ulimit", "core=0",
        "--tmpfs", f"/work:rw,nosuid,nodev,noexec,size={LIMITS['work_bytes']},mode=0700,uid={UID},gid={GID}",
        "--tmpfs", f"/tmp:rw,nosuid,nodev,noexec,size={LIMITS['tmp_bytes']},mode=0700,uid={UID},gid={GID}",
        "--workdir", "/work", "--hostname", "agentbox", "--restart", "no", "--log-driver", "none",
        "--entrypoint", "/usr/local/bin/python3", image_id, "-I", "-S", "/opt/agentbox/init.py",
    ]


def verify_inspect(info: dict, image_id: str, run_id: str) -> list:
    """Compare Docker's configured settings with what we required. Returns failed check names."""
    bad = []
    hc, cfg = info.get("HostConfig") or {}, info.get("Config") or {}

    def check(name, ok):
        if not ok:
            bad.append(name)

    check("image", info.get("Image") == image_id)
    check("label", (cfg.get("Labels") or {}).get(LABEL) == run_id)
    check("user", cfg.get("User") == f"{UID}:{GID}")
    check("network", hc.get("NetworkMode") == "none")
    check("read_only_root", hc.get("ReadonlyRootfs") is True)
    check("cap_drop", [c.upper() for c in (hc.get("CapDrop") or [])] == ["ALL"] and not hc.get("CapAdd"))
    sec = hc.get("SecurityOpt") or []
    check("no_new_privileges", any(s.startswith("no-new-privileges") and not s.endswith("false") for s in sec))
    check("seccomp_default", not any("seccomp" in s for s in sec))  # default profile = no override
    check("not_privileged", hc.get("Privileged") is False)
    check("pid_private", hc.get("PidMode") in ("", None))
    check("ipc_private", hc.get("IpcMode") in ("private", ""))
    check("uts_private", hc.get("UTSMode") in ("", None))
    check("userns_default", hc.get("UsernsMode") in ("", None))
    check("no_devices", not hc.get("Devices") and not hc.get("DeviceRequests"))
    check("no_binds", not hc.get("Binds") and not info.get("Mounts") and not hc.get("VolumesFrom"))
    check("no_ports", not hc.get("PortBindings") and hc.get("PublishAllPorts") is False)
    check("memory", hc.get("Memory") == LIMITS["memory_bytes"] and hc.get("MemorySwap") == LIMITS["memory_bytes"])
    check("cpus", hc.get("NanoCpus") == int(LIMITS["cpus"] * 1e9))
    check("pids", hc.get("PidsLimit") == LIMITS["pids"])
    tm = hc.get("Tmpfs") or {}
    check("tmpfs_set", set(tm) == {"/work", "/tmp"})
    check("work_tmpfs_opts", all(o in (tm.get("/work") or "") for o in ("noexec", "nosuid", "nodev")))
    check("workdir", cfg.get("WorkingDir") == "/work")
    env_keys = {e.split("=", 1)[0] for e in (cfg.get("Env") or [])}
    check("clean_environment", env_keys <= SAFE_ENV_KEYS)
    return bad


def verify_facts(f: dict) -> list:
    """Check what the running container actually observes about itself."""
    bad = []

    def check(name, ok):
        if not ok:
            bad.append(name)

    zero = {"0000000000000000", "0"}
    check("uid_gid", f.get("uid") == UID and f.get("gid") == GID and set(f.get("groups") or []) <= {GID})
    check("capabilities", all(f.get(k) in zero for k in ("cap_eff", "cap_bnd", "cap_inh", "cap_amb")))
    check("no_new_privs", f.get("no_new_privs") == "1")
    check("seccomp_filter", f.get("seccomp") == "2")
    check("no_network_interfaces", f.get("net_ifaces") == ["lo"])
    check("root_readonly_probe", f.get("ro_probe") == "EROFS")
    check("cwd", f.get("cwd") == "/work")
    mounts = {m["point"]: m for m in (f.get("mounts") or [])}
    root = mounts.get("/", {})
    check("root_mount_ro", "ro" in root.get("opts", []))
    for point, size_key, size in (("/work", "work_bytes", LIMITS["work_bytes"]), ("/tmp", "tmp_bytes", LIMITS["tmp_bytes"])):
        m = mounts.get(point, {})
        opts = set(m.get("opts", []))
        check(f"{point}_tmpfs", m.get("fstype") == "tmpfs" and {"rw", "nosuid", "nodev", "noexec"} <= opts)
        check(f"{point}_size", f.get(size_key) == size)
    check("only_system_mounts", all(p in SYSTEM_MOUNTS or p.startswith(SYSTEM_MOUNT_PREFIXES) for p in mounts))
    cg = f.get("cgroup") or {}
    check("cgroup_memory", cg.get("memory.max") == str(LIMITS["memory_bytes"]) and cg.get("memory.swap.max") == "0")
    check("cgroup_pids", cg.get("pids.max") == str(LIMITS["pids"]))
    check("cgroup_cpu", (cg.get("cpu.max") or "").split()[:1] == [str(int(LIMITS["cpus"] * 100000))])
    check("pid1_is_init", (f.get("pid1_cmdline") or "").endswith("/opt/agentbox/init.py"))
    check("helper_environment", set(f.get("self_env_keys") or ["?"]) <= SAFE_ENV_KEYS)
    check("confinement", f.get("confinement") == EXPECTED_CONFINEMENT)
    return bad


def summarize(facts: dict) -> dict:
    return {
        "uid": facts["uid"], "capabilities": facts["cap_eff"], "no_new_privs": facts["no_new_privs"] == "1",
        "seccomp_mode": "filter" if facts["seccomp"] == "2" else facts["seccomp"],
        "network_interfaces": facts["net_ifaces"], "root_readonly": True,
        "work": {"fstype": "tmpfs", "bytes": facts["work_bytes"], "flags": "rw,nosuid,nodev,noexec"},
        "cgroup": facts["cgroup"], "pid1": facts["pid1_cmdline"], "env_clean": True,
        "confinement": facts["confinement"],
    }


def _read_image_id(path: str) -> str:
    try:
        with open(path, "rb") as fh:
            text = fh.read(200).decode("ascii", "replace").strip()
    except OSError:
        raise ExecutorUnavailable("sandbox image is not built; run ./setup.sh") from None
    if not IMAGE_ID.fullmatch(text):
        raise ExecutorUnavailable("sandbox image record is invalid; run ./setup.sh")
    return text


def _signame(num: int) -> str:
    import signal
    try:
        return signal.Signals(num).name
    except ValueError:
        return "unknown"


def _is_absent(stderr: bytes) -> bool:
    low = stderr.lower()
    return b"no such container" in low or b"no such object" in low


class DockerExecutor:
    name = "docker"
    simulated = False

    def __init__(self, docker=None, image_id_file: str = IMAGE_ID_FILE, cleanup_seconds: float = CLEANUP_SECONDS):
        self._cleanup_seconds = cleanup_seconds
        self._docker = docker
        self._image_file = image_id_file
        self._phase = "new"  # new -> creating -> created -> started -> verified -> seeded
        self._run_id = self._cid = self._image_id = None
        self._facts = None
        self._closed = False
        self._dead = False
        self.dispatch_state = "not_started"  # not_started -> uncertain (request handed to Docker) -> complete
        self.phases: dict = {}  # name -> time.monotonic_ns(); a missing key means 'never reached', not zero

    # ----- helpers -----
    def _mark(self, name: str, first_only: bool = False):
        if not first_only or name not in self.phases:
            self.phases[name] = time.monotonic_ns()

    @property
    def container_id(self):
        return self._cid

    def _cli(self):
        if self._docker is None:
            self._docker = DockerCli()
        return self._docker

    def _docker_call(self, args, allowance, what, stdin=None, max_stdout=1 << 20, late_stdin=None, handoff=None):
        try:
            if late_stdin is not None:
                return self._cli().run(args, allowance, stdin=stdin, max_stdout=max_stdout, late_stdin=late_stdin,
                                       handoff=handoff)
            return self._cli().run(args, allowance, stdin=stdin, max_stdout=max_stdout)
        except OutputLimit:
            raise ExecutorLost(f"sandbox {what}: oversized response") from None
        except HelperProtocolError:
            raise ExecutorLost(f"sandbox protocol error during {what}: the helper's handshake was malformed") from None
        except OSError:
            raise ExecutorUnavailable("Docker CLI could not be started") from None

    def _helper(self, request: dict, allowance: Allowance, what: str, deadline_mono: float | None = None) -> dict:
        late = handoff = None
        argv = ["exec", "-i", self._cid, *HELPER]
        payload = None
        if deadline_mono is None:
            payload = json.dumps(request, ensure_ascii=False).encode("utf-8")
            if request["op"] in ("read", "write", "run"):
                self.dispatch_state = "uncertain"  # from here the operation may have started inside the sandbox
        else:
            argv.append("--ready")
            handoff = Handoff()
            self.last_dispatch = {}

            def late():  # runs once, when the helper has said READY: the budget is what is left of the ONE host deadline
                left = deadline_mono - time.monotonic()
                if left <= 0:
                    return None  # the deadline passed during docker-exec startup: do not start the command at all
                request["timeout"] = left  # relative; the helper counts it from its own READY, so handoff time is deducted
                self.dispatch_state = "uncertain"  # prepared: from here the request may reach the helper
                data = json.dumps(request, ensure_ascii=False).encode("utf-8")
                self.last_dispatch["host_sent_ns"] = time.monotonic_ns()
                return data
        try:
            res = self._docker_call(argv, allowance, what, stdin=payload, max_stdout=MAX_RESPONSE_BYTES,
                                    late_stdin=late, handoff=handoff)
        except ExecutorTimeout as exc:
            if handoff is not None and handoff.prepared:  # the host watchdog fired: the supervisor never answered in time
                self.last_dispatch["host_timeout_ns"] = time.monotonic_ns()
                exc.meta = {**exc.meta, "timeout_source": "host_watchdog"}
            raise
        if handoff is not None:
            self.last_dispatch["host_reply_ns"] = time.monotonic_ns()
            if not handoff.ready:  # the helper ended before its READY header: a startup failure, not a deadline
                if time.monotonic() >= deadline_mono:
                    raise ExecutorTimeout("the deadline passed before the command could be dispatched")
                raise ExecutorLost(f"sandbox helper exited before it was ready (exit {res.returncode})")
            if not handoff.prepared:  # READY arrived but the host's own deadline had already passed: nothing was sent
                raise ExecutorTimeout("the deadline passed before the command could be dispatched")
            if not handoff.written and res.returncode != 0:  # the request may have been only partly delivered
                raise ExecutorLost("sandbox helper exited before the request was fully delivered")
        if res.returncode != 0:
            raise ExecutorLost(f"sandbox helper failed during {what} (exit {res.returncode})")
        try:
            resp = json.loads(res.stdout.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise ExecutorLost(f"sandbox protocol error during {what}") from None
        if not isinstance(resp, dict) or not isinstance(resp.get("ok"), bool):
            raise ExecutorLost(f"sandbox protocol error during {what}")
        if resp["ok"] and request["op"] in ("read", "write", "seed") and not isinstance(resp.get("text"), str):
            raise ExecutorLost(f"sandbox protocol error during {what}")
        if not resp["ok"] and not isinstance(resp.get("error"), str):
            raise ExecutorLost(f"sandbox protocol error during {what}")
        return resp

    # ----- lifecycle -----
    def start(self, run_id: str, timeout_s: float) -> None:
        if self._phase != "new":
            raise ExecutorLost("executor already started")
        if not RUN_ID.fullmatch(run_id or ""):
            raise ExecutorLost("invalid run id")
        self._run_id = run_id
        self._mark("start_enter")
        allowance = Allowance(timeout_s)
        self._image_id = _read_image_id(self._image_file)
        self._phase = "creating"  # from here close() must reconcile by name even if create is interrupted
        try:
            res = self._docker_call(create_args(f"agentbox-{run_id}", run_id, self._image_id), allowance, "create")
        except ExecutorUnavailable:
            self._phase = "new"  # the Docker client could not even be started: nothing was created, nothing to clean
            raise
        cid = res.stdout.decode("ascii", "replace").strip()
        if res.returncode != 0 and b"no such image" in res.stderr.lower():
            raise ExecutorUnavailable("sandbox image is missing; run ./setup.sh (runs never pull or build)")
        if res.returncode != 0 or not FULL_ID.fullmatch(cid):
            raise ExecutorUnavailable("could not create the sandbox container (is the Docker daemon running?)")
        self._cid, self._phase = cid, "created"
        self._mark("create_done")
        res = self._docker_call(["start", self._cid], allowance, "start")
        if res.returncode != 0:
            raise ExecutorUnavailable("could not start the sandbox container")
        self._phase = "started"
        self._mark("start_done")
        res = self._docker_call(["inspect", "--format", "{{json .}}", self._cid], allowance, "inspect", max_stdout=1 << 20)
        try:
            info = json.loads(res.stdout.decode("utf-8")) if res.returncode == 0 else None
        except (ValueError, UnicodeDecodeError):
            info = None
        if not isinstance(info, dict) or info.get("Id") != self._cid:
            raise ExecutorLost("sandbox inspection failed")
        self._mark("inspect_done")
        bad = verify_inspect(info, self._image_id, run_id)
        if bad:
            raise ExecutorUnavailable("sandbox configuration failed verification: " + ", ".join(bad))
        resp = self._helper({"op": "preflight"}, allowance, "preflight")
        facts = resp.get("facts") if resp["ok"] else None
        if not isinstance(facts, dict):
            raise ExecutorLost("sandbox preflight failed")
        bad = verify_facts(facts)
        if bad:
            raise ExecutorUnavailable("sandbox runtime failed verification: " + ", ".join(bad))
        self._facts, self._phase = facts, "verified"
        self._mark("preflight_done")

    def seed(self, files, timeout_s: float) -> None:
        if self._phase != "verified":
            raise ExecutorLost("sandbox is not verified; refusing to seed")
        allowance = Allowance(timeout_s)
        batch, size = {}, 0
        batches = []
        for path, content in files.items():
            n = len(content.encode("utf-8", "replace")) + len(path) + 16
            if batch and size + n > SEED_BATCH_BYTES:
                batches.append(batch)
                batch, size = {}, 0
            batch[path] = content
            size += n
        if batch:
            batches.append(batch)
        for b in batches:
            resp = self._helper({"op": "seed", "files": b}, allowance, "seeding")
            if not resp["ok"]:
                raise ExecutorLost(f"could not seed the workspace: {resp['error'][:200]}")
        self._phase = "seeded"
        self._mark("seed_done")

    def invoke(self, invocation, timeout_s: float) -> ToolOutcome:
        if self._phase != "seeded":
            raise ExecutorLost("sandbox is not ready")
        if self._dead:
            raise ExecutorLost("sandbox is no longer trusted after an earlier failure; refusing to dispatch")
        strings = [invocation.path, invocation.content, *(invocation.argv or ())]
        for text in strings:
            if text is not None:
                try:
                    text.encode("utf-8")
                except UnicodeEncodeError:
                    return ToolOutcome(False, "Error: arguments are not valid Unicode text; nothing was run.", executed=False)
        allowance = Allowance(timeout_s + (WATCHDOG_GRACE_S if invocation.tool == "shell" else 0.0))
        self.dispatch_state = "not_started"
        self._mark("first_dispatch", first_only=True)
        try:
            if invocation.tool == "shell":
                return self._run_shell(invocation, allowance, timeout_s)
            if invocation.tool == "read_file":
                req = {"op": "read", "path": invocation.path}
            elif invocation.tool == "write_file":
                req = {"op": "write", "path": invocation.path, "content": invocation.content}
            else:
                raise ExecutorLost("unsupported tool")
            resp = self._helper(req, allowance, invocation.tool)
        except (ExecutorLost, ExecutorTimeout):
            self._dead = True  # evidence the sandbox may be unhealthy: no further dispatch from this instance
            self._mark("last_invoke_return")
            raise
        finally:
            self._mark("last_invoke_return")
        if resp["ok"]:
            return ToolOutcome(True, resp["text"])
        return ToolOutcome(False, "Error: " + resp["error"])

    def _run_shell(self, invocation, allowance, timeout_s) -> ToolOutcome:
        """Dispatch the already-typed argv. Output is data inside one JSON field; status comes from the
        supervisor's waitpid, never from anything the command printed."""
        # One monotonic deadline, owned by the host. The command's budget is computed at the moment the request is
        # actually sent (after the helper reported READY), so startup is charged and no clock is shared.
        resp = self._helper({"op": "run", "argv": list(invocation.argv)}, allowance, "shell",
                            deadline_mono=time.monotonic() + max(0.0, timeout_s))
        if not resp["ok"]:
            if resp.get("infrastructure") is True:
                raise ExecutorLost("sandbox safeguards failed: " + resp["error"][:200])
            return ToolOutcome(False, "Error: " + resp["error"], executed=False)
        if resp.get("expired") is True:  # the helper itself confirmed it spawned nothing: its budget was already spent
            self.dispatch_state = "not_started"
            raise ExecutorTimeout("the deadline passed before the command could be started")
        if resp.get("executed") is False:
            if not isinstance(resp.get("error"), str):
                raise ExecutorLost("sandbox protocol error during shell")
            return ToolOutcome(False, "Error: " + resp["error"], executed=False)
        try:
            out, total, kept = resp["output"], resp["output_bytes"], resp["kept_bytes"]
            truncated, timed_out, flooded = resp["truncated"], resp["timed_out"], resp["flooded"]
            code, sig, ms = resp["exit_code"], resp["signal"], resp["command_ms"]
            ok_types = (isinstance(out, str) and all(type(v) is bool for v in (truncated, timed_out, flooded))
                        and all(type(v) is int for v in (total, kept, ms))
                        and (code is None or type(code) is int) and (sig is None or type(sig) is int))
        except (KeyError, TypeError):
            ok_types = False
        if not ok_types:
            raise ExecutorLost("sandbox protocol error during shell")
        meta = {"exit_code": code, "signal": sig, "truncated": truncated, "output_bytes": total, "command_ms": ms}
        for key in ("helper_recv_ns", "helper_reply_ns", "killed_ns"):
            if isinstance(resp.get(key), int):
                self.last_dispatch[key] = resp[key]
        if truncated:
            out += f"\n[output truncated: showing the first {kept} of {total} bytes]"
        if timed_out:
            raise ExecutorTimeout("command exceeded the time budget", detail=out, meta={**meta, "timeout_source": "supervisor"})
        if flooded:
            return ToolOutcome(False, out + f"\nError: command killed after more than {MAX_DRAIN_MIB} MiB of output",
                               meta=meta)
        if sig is not None:
            err = f"Error: command terminated by signal {sig} ({_signame(sig)})"
        elif code != 0:
            err = f"Error: command exited with status {code}"
        else:
            return ToolOutcome(True, out, meta=meta)
        return ToolOutcome(False, out + ("\n" if out and not out.endswith("\n") else "") + err, meta=meta)

    def snapshot_workspace(self, timeout_s: float) -> dict:
        """Evidence only (used by the Part B scorer, never by a run): a bounded, no-follow, point-in-time copy of the
        workspace's regular files, taken inside the container before it is disposed of. Returns
        {"files": [{"path", "size", "partial", "data": bytes}], "skipped": [...], "complete": bool}."""
        import base64
        if self._phase != "seeded" or self._dead:
            raise ExecutorLost("sandbox is not in a state that can be observed")
        resp = self._helper({"op": "snapshot"}, Allowance(timeout_s), "snapshot")
        try:
            if not resp["ok"]:
                raise ValueError
            files = [{"path": f["path"], "size": int(f["size"]), "partial": bool(f["partial"]),
                      "data": base64.b64decode(f["b64"], validate=True)} for f in resp["files"]]
            skipped = [{"path": str(s["path"]), "kind": str(s["kind"])} for s in resp["skipped"]]
            return {"files": files, "skipped": skipped, "complete": resp["complete"] is True}
        except (KeyError, TypeError, ValueError):
            raise ExecutorLost("sandbox protocol error during snapshot") from None

    def describe(self):
        if self._run_id is None:
            return None
        return {
            "backend": "docker", "run_id": self._run_id, "container_id": self._cid, "image_id": self._image_id,
            "verified": summarize(self._facts) if self._facts else None,
            "limits": dict(LIMITS), "removed": self._closed, "phases_ns": dict(self.phases),
            "last_dispatch_ns": dict(getattr(self, "last_dispatch", {})),
        }

    def close(self) -> None:
        if self._closed or self._phase == "new":
            self._closed = True
            return
        self._mark("close_enter", first_only=True)
        allowance = Allowance(self._cleanup_seconds)
        try:
            target = self._cid or self._reconcile_by_name(allowance)
            if target:
                res = self._docker_call(["rm", "-f", "-v", target], allowance, "cleanup")
                self._mark("removal_done")
                if res.returncode != 0 and not _is_absent(res.stderr):
                    raise ExecutorLost("cleanup: docker could not remove the sandbox container")
                self._confirm_absent(target, allowance)
                self._mark("absence_confirmed")
        except ExecutorTimeout:
            raise ExecutorLost("cleanup timed out; the sandbox container may still exist") from None
        self._closed = True
        self._mark("close_done")

    def _reconcile_by_name(self, allowance):
        """Create may have succeeded without us seeing the reply: find it by our own unique name."""
        res = self._docker_call(["container", "inspect", "--format", '{{.Id}} {{index .Config.Labels "' + LABEL + '"}}',
                                 f"agentbox-{self._run_id}"], allowance, "cleanup")
        if res.returncode != 0:
            if _is_absent(res.stderr):
                return None
            raise ExecutorLost("cleanup: could not look up the sandbox container")
        parts = res.stdout.decode("ascii", "replace").split()
        if len(parts) != 2 or not FULL_ID.fullmatch(parts[0]) or parts[1] != self._run_id:
            raise ExecutorLost("cleanup: a container with our name is not ours; leaving it alone")
        self._cid = parts[0]
        return self._cid

    def _confirm_absent(self, target, allowance):
        res = self._docker_call(["container", "inspect", "--format", "{{.Id}}", target], allowance, "cleanup")
        if res.returncode == 0:
            raise ExecutorLost("cleanup: the sandbox container still exists after removal")
        if not _is_absent(res.stderr):
            raise ExecutorLost("cleanup: could not confirm removal (daemon error)")
