"""Docker fakes for deterministic, daemon-free tests of the real DockerExecutor logic."""
import json
import os
import time
import uuid

from agentbox_core import sandbox as sb
from agentbox_core.dockerio import DockerResult

IMAGE = "sha256:" + "a" * 64


def good_info(cid, run_id, image=IMAGE):
    return {
        "Id": cid, "Image": image,
        "Config": {"User": "10001:10001", "WorkingDir": "/work", "Labels": {sb.LABEL: run_id},
                   "Env": ["PATH=/usr/local/bin:/usr/bin", "LANG=C.UTF-8", "HOME=/work", "GPG_KEY=x"]},
        "Mounts": [],
        "HostConfig": {
            "NetworkMode": "none", "ReadonlyRootfs": True, "CapDrop": ["ALL"], "CapAdd": None,
            "SecurityOpt": ["no-new-privileges"], "Privileged": False, "PidMode": "", "IpcMode": "private",
            "UTSMode": "", "UsernsMode": "", "Devices": None, "DeviceRequests": None, "Binds": None,
            "VolumesFrom": None, "PortBindings": {}, "PublishAllPorts": False,
            "Memory": sb.LIMITS["memory_bytes"], "MemorySwap": sb.LIMITS["memory_bytes"],
            "NanoCpus": int(sb.LIMITS["cpus"] * 1e9), "PidsLimit": sb.LIMITS["pids"],
            "Tmpfs": {"/work": "rw,nosuid,nodev,noexec,size=33554432", "/tmp": "rw,nosuid,nodev,noexec"},
        },
    }


def good_facts():
    return {
        "uid": 10001, "gid": 10001, "groups": [10001],
        "cap_eff": "0000000000000000", "cap_bnd": "0000000000000000",
        "cap_inh": "0000000000000000", "cap_amb": "0000000000000000",
        "no_new_privs": "1", "seccomp": "2", "net_ifaces": ["lo"], "ro_probe": "EROFS", "cwd": "/work",
        "mounts": [
            {"point": "/", "opts": ["ro", "relatime"], "fstype": "overlay"},
            {"point": "/work", "opts": ["rw", "nosuid", "nodev", "noexec"], "fstype": "tmpfs"},
            {"point": "/tmp", "opts": ["rw", "nosuid", "nodev", "noexec"], "fstype": "tmpfs"},
            {"point": "/proc", "opts": ["rw"], "fstype": "proc"},
            {"point": "/etc/hosts", "opts": ["rw"], "fstype": "ext4"},
        ],
        "work_bytes": sb.LIMITS["work_bytes"], "tmp_bytes": sb.LIMITS["tmp_bytes"],
        "cgroup": {"memory.max": str(sb.LIMITS["memory_bytes"]), "memory.swap.max": "0",
                   "pids.max": "32", "cpu.max": "50000 100000"},
        "pid1_cmdline": "/usr/local/bin/python3 -I -S /opt/agentbox/init.py",
        "self_env_keys": ["PATH", "HOME", "LANG"],
        "confinement": dict(sb.EXPECTED_CONFINEMENT),
    }


def _res(rc=0, out=b"", err=b""):
    return DockerResult(rc, out if isinstance(out, bytes) else out.encode(), err if isinstance(err, bytes) else err.encode())


class FakeDaemon:
    """Behaves like the Docker CLI for exactly the calls DockerExecutor makes."""

    def __init__(self, image=IMAGE, info_patch=None, facts_patch=None):
        self.image = image
        self.info_patch = info_patch or (lambda info: info)
        self.facts_patch = facts_patch or (lambda facts: facts)
        self.containers = {}   # cid -> {"name", "run"}
        self.files = {}        # simulated workspace: path -> content
        self.calls = []        # (args, stdin, remaining_seconds)
        self.fail_create = False
        self.lose_create_reply = False
        self.rm_fail = 0
        self.confirm_error = False
        self.exec_override = None   # callable(request) -> DockerResult
        self.foreign_name = None    # (name, label) container that is not ours
        self.run_requests = []
        self.ready_delay = 0.0   # how long the "helper" takes to say READY (docker exec + interpreter startup)
        self.late_calls = 0
        self.helper_exits_early = None  # exit code of a helper that dies before printing READY
        self.run_response = {"ok": True, "executed": True, "output": "fake out\n", "truncated": False,
                             "output_bytes": 9, "kept_bytes": 9, "timed_out": False, "flooded": False,
                             "exit_code": 0, "signal": None, "command_ms": 3}

    def run(self, args, allowance, stdin=None, max_stdout=0, max_stderr=0, late_stdin=None, handoff=None):
        from agentbox_core.errors import ExecutorTimeout
        left = allowance.require()
        a = list(args)
        if late_stdin is not None:  # the real runner calls this when the helper prints READY
            if self.ready_delay:
                time.sleep(self.ready_delay)
            if self.helper_exits_early is not None:  # the helper ended before READY: the callback never runs
                if handoff is not None:
                    handoff.ready = False
                return _res(self.helper_exits_early, err="boom")
            stdin = late_stdin()
            self.late_calls += 1
            if handoff is not None:
                handoff.ready, handoff.prepared, handoff.written = True, bool(stdin), bool(stdin)
        self.calls.append((list(args), stdin, left))
        if a[0] == "create":
            if a[a.index("-I") - 1] != self.image:
                return _res(1, err="Error response from daemon: No such image: " + a[a.index("-I") - 1])
            if self.fail_create:
                return _res(1, err="boom")
            name = a[a.index("--name") + 1]
            run = a[a.index("--label") + 1].split("=", 1)[1]
            cid = uuid.uuid4().hex + uuid.uuid4().hex
            self.containers[cid] = {"name": name, "run": run}
            if self.lose_create_reply:
                raise ExecutorTimeout("lost reply")
            return _res(0, cid + "\n")
        if a[0] == "start":
            return _res(0, a[1])
        if a[0] == "inspect":
            cid = a[-1]
            c = self.containers[cid]
            return _res(0, json.dumps(self.info_patch(good_info(cid, c["run"], self.image))))
        if a[0] == "exec":
            if stdin is None:  # the late request was withheld (deadline already passed)
                return _res(0, json.dumps({"ok": False, "error": "malformed request"}))
            req = json.loads(stdin.decode())
            if self.exec_override:
                return self.exec_override(req)
            return self._helper(req)
        if a[0] == "rm":
            if self.rm_fail > 0:
                self.rm_fail -= 1
                return _res(1, err="Error response from daemon: cannot remove")
            self.containers.pop(a[-1], None)
            return _res(0, a[-1])
        if a[:2] == ["container", "inspect"]:
            target, fmt = a[-1], a[3]
            if self.confirm_error and fmt == "{{.Id}}":
                return _res(1, err="Cannot connect to the Docker daemon")
            if self.foreign_name and target == self.foreign_name[0]:
                return _res(0, "f" * 64 + " " + self.foreign_name[1])
            for cid, c in self.containers.items():
                if target in (cid, c["name"]):
                    return _res(0, f"{cid} {c['run']}" if "Labels" in fmt else cid)
            return _res(1, err=f"Error response from daemon: No such container: {target}")
        raise AssertionError(f"unexpected docker call {a[:3]}")

    def _helper(self, req):
        op = req["op"]
        if op == "preflight":
            return _res(0, json.dumps({"ok": True, "facts": self.facts_patch(good_facts())}))
        if op == "seed":
            self.files.update(req["files"])
            return _res(0, json.dumps({"ok": True, "text": "seeded"}))
        if op == "write":
            self.files[req["path"]] = req["content"]
            return _res(0, json.dumps({"ok": True, "text": f"Wrote {len(req['content'])} bytes to {req['path']}"}))
        if op == "run":
            self.run_requests.append(req)
            r = self.run_response(req) if callable(self.run_response) else self.run_response
            return _res(0, json.dumps(r))
        if op == "read":
            if req["path"] not in self.files:
                return _res(0, json.dumps({"ok": False, "error": f"{req['path']}: No such file or directory"}))
            return _res(0, json.dumps({"ok": True, "text": self.files[req["path"]]}))
        raise AssertionError(op)


def image_file(tmpdir, text=IMAGE + "\n"):
    path = os.path.join(tmpdir, "image-id")
    with open(path, "w") as fh:
        fh.write(text)
    return path
