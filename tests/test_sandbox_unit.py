import json
import os
import tempfile
import time
import unittest
from unittest import mock

from agentbox_core import approval as ap
from agentbox_core import sandbox as sb
from agentbox_core.controller import run_agent
from agentbox_core.errors import ExecutorLost, ExecutorTimeout, ExecutorUnavailable
from agentbox_core.executor import ToolOutcome
from agentbox_core.model import ScriptedModel
from agentbox_core.policy import Invocation

from .fakes import IMAGE, FakeDaemon, _res, good_facts, good_info, image_file
from .helpers import FakeClock, ScriptedApprover, call, policy, task, types

RUN = "0123456789abcdef0123456789abcdef"


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.imgfile = image_file(self._tmp.name)

    def executor(self, daemon):
        return sb.DockerExecutor(docker=daemon, image_id_file=self.imgfile)

    def ops(self, daemon):
        return [json.loads(s.decode())["op"] for a, s, _ in daemon.calls if a[0] == "exec"]

    def started(self, d):
        ex = self.executor(d)
        ex.start(RUN, 30)
        ex.seed({}, 30)
        return ex


class CreateArgs(unittest.TestCase):
    def test_fixed_hardened_argv(self):
        a = sb.create_args("agentbox-x", RUN, IMAGE)
        joined = " ".join(a)
        for needle in ("--pull=never", "--network none", "--read-only", "--cap-drop ALL", "--user 10001:10001",
                       "--security-opt no-new-privileges", "--pids-limit 32", "--memory 268435456", "--cpus 0.5",
                       "--workdir /work", "nosuid,nodev,noexec"):
            self.assertIn(needle, joined)
        for forbidden in ("--privileged", "-v ", "--volume", "--mount", "-p ", "--publish", "--device", "--pid host",
                          "--network host", "docker.sock", "--env", " -e ", "--add-host", "seccomp=unconfined",
                          "--cap-add", "--userns"):
            self.assertNotIn(forbidden, joined)
        self.assertEqual(a.count(IMAGE), 1)
        self.assertEqual(a[a.index(IMAGE) - 2:a.index(IMAGE)], ["--entrypoint", "/usr/local/bin/python3"])


class Lifecycle(Base):
    def test_happy_path_order_and_nothing_secret_in_argv(self):
        d = FakeDaemon()
        ex = self.executor(d)
        secret = "TOP-SECRET-CONTENT-é"
        ex.start(RUN, 30)
        ex.seed({"a/b.txt": secret}, 30)
        out = ex.invoke(Invocation("read_file", path="a/b.txt"), 30)
        self.assertEqual((out.ok, out.text), (True, secret))
        out = ex.invoke(Invocation("write_file", path="c.txt", content=secret + "2"), 30)
        self.assertTrue(out.ok)
        order = [a[0] for a, _, _ in d.calls]
        self.assertEqual(order[:4], ["create", "start", "inspect", "exec"])
        self.assertEqual(self.ops(d)[:2], ["preflight", "seed"])  # seed only after verification
        for args, stdin, _ in d.calls:
            self.assertNotIn(secret, " ".join(args))
        self.assertTrue(any(secret.encode() in (s or b"") or secret.encode("unicode_escape") in (s or b"")
                            or json.dumps(secret, ensure_ascii=False).encode() in (s or b"") for _, s, _ in d.calls))
        self.assertEqual(ex.describe()["container_id"], ex.container_id)
        ex.close()
        self.assertEqual(d.containers, {})
        self.assertTrue(ex.describe()["removed"])

    def test_close_is_idempotent_and_free_after_success(self):
        d = FakeDaemon()
        ex = self.executor(d)
        ex.start(RUN, 30)
        ex.close()
        n = len(d.calls)
        ex.close()
        self.assertEqual(len(d.calls), n)

    def test_close_before_start_does_nothing(self):
        d = FakeDaemon()
        self.executor(d).close()
        self.assertEqual(d.calls, [])

    def test_close_retries_after_failed_removal(self):
        d = FakeDaemon()
        d.rm_fail = 1
        ex = self.executor(d)
        ex.start(RUN, 30)
        with self.assertRaises(ExecutorLost):
            ex.close()
        self.assertEqual(len(d.containers), 1)
        ex.close()
        self.assertEqual(d.containers, {})

    def test_daemon_failure_is_not_confirmed_absence(self):
        d = FakeDaemon()
        d.confirm_error = True
        ex = self.executor(d)
        ex.start(RUN, 30)
        with self.assertRaises(ExecutorLost) as cm:
            ex.close()
        self.assertIn("could not confirm", str(cm.exception))

    def test_create_failure_then_close_finds_nothing_and_removes_nothing(self):
        d = FakeDaemon()
        d.fail_create = True
        ex = self.executor(d)
        with self.assertRaises(ExecutorUnavailable):
            ex.start(RUN, 30)
        ex.close()
        self.assertFalse(any(a[0] == "rm" for a, _, _ in d.calls))

    def test_lost_create_reply_is_reconciled_by_unique_name(self):
        d = FakeDaemon()
        d.lose_create_reply = True
        ex = self.executor(d)
        with self.assertRaises(ExecutorTimeout):
            ex.start(RUN, 30)
        self.assertEqual(len(d.containers), 1)
        ex.close()
        self.assertEqual(d.containers, {})

    def test_never_removes_a_container_that_is_not_ours(self):
        d = FakeDaemon()
        d.fail_create = True
        d.foreign_name = (f"agentbox-{RUN}", "someone-else")
        ex = self.executor(d)
        with self.assertRaises(ExecutorUnavailable):
            ex.start(RUN, 30)
        with self.assertRaises(ExecutorLost):
            ex.close()
        self.assertFalse(any(a[0] == "rm" for a, _, _ in d.calls))

    def test_rm_targets_only_own_full_id(self):
        d = FakeDaemon()
        other = FakeDaemon()
        ex = self.executor(d)
        ex.start(RUN, 30)
        d.containers["b" * 64] = {"name": "agentbox-other", "run": "x"}  # a concurrent run's container
        ex.close()
        rms = [a for a, _, _ in d.calls if a[0] == "rm"]
        self.assertEqual(rms, [["rm", "-f", "-v", ex.container_id]])
        self.assertIn("b" * 64, d.containers)

    def test_run_id_must_be_controller_shaped(self):
        for bad in ("", "short", "G" * 32, RUN.upper(), RUN + "0"):
            with self.assertRaises(ExecutorLost):
                self.executor(FakeDaemon()).start(bad, 30)


class ImageHandling(Base):
    def test_missing_image_record(self):
        os.unlink(self.imgfile)
        d = FakeDaemon()
        with self.assertRaises(ExecutorUnavailable) as cm:
            self.executor(d).start(RUN, 30)
        self.assertIn("setup.sh", str(cm.exception))
        self.assertEqual(d.calls, [])

    def test_invalid_image_record(self):
        for text in ("latest\n", "sha256:xyz\n", "", "sha256:" + "A" * 64):
            image_file(self._tmp.name, text)
            with self.assertRaises(ExecutorUnavailable):
                self.executor(FakeDaemon()).start(RUN, 30)

    def test_image_absent_in_daemon_never_pulls_and_fails_in_one_round_trip(self):
        d = FakeDaemon(image="sha256:" + "b" * 64)
        with self.assertRaises(ExecutorUnavailable) as cm:
            self.executor(d).start(RUN, 30)
        self.assertIn("never pull", str(cm.exception))
        self.assertEqual([a[0] for a, _, _ in d.calls], ["create"])  # no separate image pre-check any more
        self.assertNotIn("sha256:", str(cm.exception))


class Verification(Base):
    INSPECT = {
        "image": lambda i: i.update(Image="sha256:" + "c" * 64),
        "network": lambda i: i["HostConfig"].update(NetworkMode="bridge"),
        "readonly": lambda i: i["HostConfig"].update(ReadonlyRootfs=False),
        "capdrop": lambda i: i["HostConfig"].update(CapDrop=[]),
        "capadd": lambda i: i["HostConfig"].update(CapAdd=["NET_ADMIN"]),
        "nnp": lambda i: i["HostConfig"].update(SecurityOpt=[]),
        "seccomp": lambda i: i["HostConfig"].update(SecurityOpt=["no-new-privileges", "seccomp=unconfined"]),
        "privileged": lambda i: i["HostConfig"].update(Privileged=True),
        "pid": lambda i: i["HostConfig"].update(PidMode="host"),
        "binds": lambda i: i["HostConfig"].update(Binds=["/:/host"]),
        "mounts": lambda i: i.update(Mounts=[{"Type": "bind", "Source": "/", "Destination": "/h"}]),
        "devices": lambda i: i["HostConfig"].update(Devices=[{"PathOnHost": "/dev/kvm"}]),
        "ports": lambda i: i["HostConfig"].update(PortBindings={"80/tcp": [{}]}),
        "memory": lambda i: i["HostConfig"].update(Memory=0),
        "pids": lambda i: i["HostConfig"].update(PidsLimit=0),
        "cpus": lambda i: i["HostConfig"].update(NanoCpus=0),
        "user": lambda i: i["Config"].update(User="0:0"),
        "label": lambda i: i["Config"].update(Labels={}),
        "proxy_env": lambda i: i["Config"].update(Env=["PATH=/x", "HTTP_PROXY=http://synthetic.invalid"]),
        "secret_env": lambda i: i["Config"].update(Env=["AGENTBOX_SYNTHETIC=1"]),
        "tmpfs": lambda i: i["HostConfig"].update(Tmpfs={"/work": "rw"}),
    }
    FACTS = {
        "uid": lambda f: f.update(uid=0), "caps": lambda f: f.update(cap_eff="00000000a80425fb"),
        "bounding": lambda f: f.update(cap_bnd="0000003fffffffff"), "nnp": lambda f: f.update(no_new_privs="0"),
        "seccomp": lambda f: f.update(seccomp="0"), "net": lambda f: f.update(net_ifaces=["eth0", "lo"]),
        "rw_root": lambda f: f.update(ro_probe="writable"),
        "root_opts": lambda f: f["mounts"][0].update(opts=["rw"]),
        "work_exec": lambda f: f["mounts"][1].update(opts=["rw", "nosuid", "nodev"]),
        "work_type": lambda f: f["mounts"][1].update(fstype="ext4"),
        "work_size": lambda f: f.update(work_bytes=2 ** 40),
        "bind_mount": lambda f: f["mounts"].append({"point": "/host", "opts": ["rw"], "fstype": "ext4"}),
        "pids": lambda f: f["cgroup"].update({"pids.max": "max"}),
        "mem": lambda f: f["cgroup"].update({"memory.max": "max"}),
        "cpu": lambda f: f["cgroup"].update({"cpu.max": "max 100000"}),
        "cgroup_missing": lambda f: f.update(cgroup={}),
        "pid1": lambda f: f.update(pid1_cmdline="/bin/sh"),
        "secret_env": lambda f: f.update(self_env_keys=["PATH", "AGENTBOX_SYNTHETIC"]),
        "fork_allowed": lambda f: f["confinement"].update(fork="allowed"),
        "thread_allowed": lambda f: f["confinement"].update(thread="allowed"),
        "socket_allowed": lambda f: f["confinement"].update(socket="allowed"),
        "kill_other_allowed": lambda f: f["confinement"].update(kill_other_pid="allowed"),
        "ptrace_allowed": lambda f: f["confinement"].update(ptrace="allowed"),
        "kill_self_denied": lambda f: f["confinement"].update(kill_self_signal0="EPERM"),
        "selftest_error": lambda f: f.update(confinement={"error": "ConfineError"}),
        "selftest_missing": lambda f: f.pop("confinement"),
        "cwd": lambda f: f.update(cwd="/"),
    }

    def test_good_fixture_passes_so_mismatch_tests_are_meaningful(self):
        ex = self.executor(FakeDaemon())
        ex.start(RUN, 30)
        ex.close()

    def test_inspect_mismatch_fails_closed_before_any_agent_data(self):
        for name, mutate in self.INSPECT.items():
            with self.subTest(name):
                d = FakeDaemon(info_patch=lambda i, m=mutate: (m(i), i)[1])
                ex = self.executor(d)
                with self.assertRaises(ExecutorUnavailable) as cm:
                    ex.start(RUN, 30)
                self.assertIn("verification", str(cm.exception))
                self.assertNotIn("exec", [a[0] for a, _, _ in d.calls])
                with self.assertRaises(ExecutorLost):
                    ex.seed({"a": "b"}, 30)
                ex.close()
                self.assertEqual(d.containers, {})

    def test_runtime_fact_mismatch_fails_closed_before_seeding(self):
        for name, mutate in self.FACTS.items():
            with self.subTest(name):
                d = FakeDaemon(facts_patch=lambda f, m=mutate: (m(f), f)[1])
                ex = self.executor(d)
                with self.assertRaises(ExecutorUnavailable):
                    ex.start(RUN, 30)
                self.assertEqual(self.ops(d), ["preflight"])
                with self.assertRaises(ExecutorLost):
                    ex.seed({"a": "b"}, 30)
                ex.close()
                self.assertEqual(d.containers, {})


class Protocol(Base):
    def started(self, d):
        ex = self.executor(d)
        ex.start(RUN, 30)
        ex.seed({}, 30)
        return ex

    def test_corrupt_helper_output_is_infrastructure_error(self):
        for out in (b"", b"not json", b"[]", b'{"ok": "yes"}', b'{"ok": true}', b'{"ok": false}', b'{"ok": true, "text": 5}',
                    b"\xff\xfe"):
            with self.subTest(out=out):
                d = FakeDaemon()
                ex = self.started(d)
                d.exec_override = lambda req, o=out: _res(0, o)
                with self.assertRaises(ExecutorLost):
                    ex.invoke(Invocation("read_file", path="a"), 30)
                ex.close()

    def test_helper_crash_is_infrastructure_error(self):
        d = FakeDaemon()
        ex = self.started(d)
        d.exec_override = lambda req: _res(137, b"", "killed")
        with self.assertRaises(ExecutorLost):
            ex.invoke(Invocation("write_file", path="a", content="x"), 30)

    def test_tool_failure_is_an_ordinary_outcome(self):
        d = FakeDaemon()
        ex = self.started(d)
        out = ex.invoke(Invocation("read_file", path="missing.txt"), 30)
        self.assertFalse(out.ok)
        self.assertTrue(out.executed)
        self.assertIn("No such file", out.text)

    def test_shell_dispatches_exact_argv_with_the_full_remaining_time(self):
        d = FakeDaemon()
        ex = self.started(d)
        argv = ("grep", "-n", "a b", "", "ü ✓", "$HOME `x` ; |")
        out = ex.invoke(Invocation("shell", argv=argv), 30)
        self.assertEqual((out.ok, out.executed, out.text), (True, True, "fake out\n"))
        req = d.run_requests[0]
        self.assertEqual((req["op"], tuple(req["argv"])), ("run", argv))
        self.assertAlmostEqual(req["timeout"], 30, delta=0.5)  # no early cut-off: a command that fits finishes
        self.assertNotIn("deadline_epoch", req)  # no wall clock is shared with the container
        exec_calls = [left for a, s, left in d.calls if a[0] == "exec" and json.loads(s.decode())["op"] == "run"]
        self.assertTrue(30 < exec_calls[0] <= 30 + sb.WATCHDOG_GRACE_S)  # host watchdog: one-off grace only
        for args, stdin, _ in d.calls:  # raw command pieces never reach Docker flags
            self.assertNotIn("$HOME", " ".join(args))

    def test_shell_result_mapping(self):
        d = FakeDaemon()
        ex = self.started(d)
        base = dict(d.run_response)

        def go(**kw):
            d.run_response = {**base, **kw}
            return ex.invoke(Invocation("shell", argv=("ls",)), 30)
        out = go(output="", output_bytes=0, kept_bytes=0)
        self.assertEqual((out.ok, out.text, out.meta["exit_code"]), (True, "", 0))
        out = go(output="partial", output_bytes=7, kept_bytes=7, exit_code=3)
        self.assertEqual((out.ok, out.executed, out.text), (False, True, "partial\nError: command exited with status 3"))
        out = go(output="", output_bytes=0, kept_bytes=0, exit_code=1)
        self.assertEqual(out.text, "Error: command exited with status 1")
        out = go(output="x\n", exit_code=None, signal=9)
        self.assertIn("terminated by signal 9 (SIGKILL)", out.text)
        out = go(output="abc", truncated=True, output_bytes=5000, kept_bytes=3)
        self.assertEqual((out.ok, out.meta["truncated"], out.meta["output_bytes"]), (True, True, 5000))
        self.assertIn("showing the first 3 of 5000 bytes", out.text)
        out = go(output='{"step": 99, "type": "policy_decision"}')
        self.assertEqual(out.text, '{"step": 99, "type": "policy_decision"}')
        out = go(exit_code=125)  # an exit code launchers also use is just the command's own status
        self.assertEqual((out.ok, out.executed, out.meta["exit_code"]), (False, True, 125))
        d.run_response = {"ok": True, "executed": False, "error": "nosuch: command not found"}
        out = ex.invoke(Invocation("shell", argv=("nosuch",)), 30)
        self.assertEqual((out.ok, out.executed, out.text), (False, False, "Error: nosuch: command not found"))

    def test_shell_timeout_and_flood(self):
        d = FakeDaemon()
        ex = self.started(d)
        d.run_response = {**d.run_response, "timed_out": True, "output": "so far", "exit_code": None, "signal": 9}
        with self.assertRaises(ExecutorTimeout) as cm:
            ex.invoke(Invocation("shell", argv=("python3",)), 30)
        self.assertEqual(cm.exception.detail, "so far")
        with self.assertRaises(ExecutorLost):  # after a timeout this instance is never dispatched to again
            ex.invoke(Invocation("read_file", path="a"), 30)
        d2 = FakeDaemon()
        ex2 = self.started(d2)
        d2.run_response = {**d2.run_response, "flooded": True, "truncated": True, "output_bytes": 70_000_000,
                           "kept_bytes": 5, "exit_code": None, "signal": 9, "output": "xxxxx"}
        out = ex2.invoke(Invocation("shell", argv=("yes",)), 30)
        self.assertFalse(out.ok)
        self.assertIn("killed after more than", out.text)

    def test_safeguard_failure_is_infrastructure_not_a_tool_failure(self):
        d = FakeDaemon()
        ex = self.started(d)
        d.run_response = {"ok": False, "infrastructure": True, "error": "launcher safeguards failed (x); command was not run"}
        with self.assertRaises(ExecutorLost) as cm:
            ex.invoke(Invocation("shell", argv=("ls",)), 30)
        self.assertIn("safeguards", str(cm.exception))
        with self.assertRaises(ExecutorLost):
            ex.invoke(Invocation("shell", argv=("ls",)), 30)
        self.assertEqual(len(d.run_requests), 1)

    def test_malformed_run_responses_are_protocol_errors(self):
        for bad in ({"ok": True, "executed": True}, {"ok": True, "executed": True, "output": 5},
                    {"ok": True, "executed": False}, {"ok": True, "executed": True, "output": "", "truncated": 1,
                    "output_bytes": 0, "kept_bytes": 0, "timed_out": False, "flooded": False, "exit_code": 0,
                    "signal": None, "command_ms": 1}):
            d = FakeDaemon()
            ex = self.started(d)
            d.run_response = bad
            with self.assertRaises(ExecutorLost):
                ex.invoke(Invocation("shell", argv=("ls",)), 30)

    def test_unicode_that_cannot_be_encoded_is_never_dispatched(self):
        d = FakeDaemon()
        ex = self.started(d)
        out = ex.invoke(Invocation("shell", argv=("echo", "\ud800")), 30)
        self.assertEqual((out.ok, out.executed), (False, False))
        out = ex.invoke(Invocation("write_file", path="a", content="\ud800"), 30)
        self.assertEqual((out.ok, out.executed), (False, False))
        self.assertEqual(d.run_requests, [])
    def test_invoke_before_ready_refused(self):
        ex = self.executor(FakeDaemon())
        with self.assertRaises(ExecutorLost):
            ex.invoke(Invocation("read_file", path="a"), 30)

    def test_seed_is_batched_by_size(self):
        d = FakeDaemon()
        ex = self.executor(d)
        ex.start(RUN, 30)
        big = "x" * (1024 * 1024)
        ex.seed({f"f{i}.txt": big for i in range(9)}, 30)
        self.assertEqual(self.ops(d).count("seed"), 3)
        self.assertEqual(len(d.files), 9)


class NearDeadline(Base):
    """The in-container supervisor and the host watchdog share ONE absolute deadline."""

    def test_short_budgets_are_passed_through_unchanged(self):
        for t in (0.2, 0.05, 1.0, 119.9):
            d = FakeDaemon()
            ex = self.started(d)
            ex.invoke(Invocation("shell", argv=("ls",)), t)
            self.assertLessEqual(d.run_requests[-1]["timeout"], t)
            self.assertGreater(d.run_requests[-1]["timeout"], t - 0.5)

    def test_grace_applies_only_to_the_exec_and_never_stacks(self):
        d = FakeDaemon()
        ex = self.started(d)
        ex.invoke(Invocation("shell", argv=("ls",)), 2.0)
        ex.invoke(Invocation("read_file", path="a"), 2.0)
        run_left = [l for a, s, l in d.calls if a[0] == "exec" and json.loads(s.decode())["op"] == "run"][0]
        read_left = [l for a, s, l in d.calls if a[0] == "exec" and json.loads(s.decode())["op"] == "read"][0]
        self.assertGreater(run_left, 2.0)
        self.assertLessEqual(run_left, 2.0 + sb.WATCHDOG_GRACE_S)
        self.assertLessEqual(read_left, 2.0)  # file tools get no grace

    def test_timed_out_command_ends_the_run_even_if_the_host_clock_has_not_expired(self):
        d = FakeDaemon()
        d.run_response = {**FakeDaemon().run_response, "timed_out": True, "output": "", "exit_code": None, "signal": 9}
        clock = FakeClock()
        tk = task([call("shell", command="ls"), call("shell", command="ls"), call("read_file", path="a")])
        tr = run_agent(task=tk, policy=policy(require_approval=[], commands=["ls"]), model=ScriptedModel(tk.script),
                       executor=self.executor(d), approver=ScriptedApprover([]), clock=clock, started_at=clock())
        self.assertEqual(tr["status"], "budget_exceeded")
        self.assertEqual(len(d.run_requests), 1)  # a timed-out command is never followed by more work
        self.assertEqual(types(tr).count("tool_call"), 1)
        self.assertEqual(d.containers, {})


class DeadlineHandshake(Base):
    """The run op's budget is computed when the request is SENT (after READY): startup is charged, no shared clock."""

    def test_slow_helper_startup_is_charged_against_the_one_deadline(self):
        d = FakeDaemon()
        ex = self.started(d)
        d.ready_delay = 0.4          # docker exec + interpreter startup took 0.4 s
        ex.invoke(Invocation("shell", argv=("ls",)), 2.0)
        self.assertLess(d.run_requests[-1]["timeout"], 1.65)   # not replenished: ~2.0 - 0.4
        self.assertGreater(d.run_requests[-1]["timeout"], 1.2)

    def test_deadline_passing_during_startup_never_starts_the_command(self):
        d = FakeDaemon()
        ex = self.started(d)
        d.ready_delay = 0.35
        with self.assertRaises(ExecutorTimeout):
            ex.invoke(Invocation("shell", argv=("ls",)), 0.2)
        self.assertEqual(d.run_requests, [])           # the request was withheld: no agent work after the deadline
        self.assertEqual(ex.dispatch_state, "not_started")

    def test_not_started_timeout_is_reported_as_not_executed(self):
        d = FakeDaemon()
        d.ready_delay = 0.0
        clock = FakeClock()
        tk = task([call("shell", command="ls"), call("shell", command="ls")])
        ex = self.executor(d)
        orig = ex.invoke

        def slow(inv, timeout_s):
            d.ready_delay = timeout_s + 0.2
            return orig(inv, timeout_s)
        ex.invoke = slow
        tr = run_agent(task=tk, policy=policy(require_approval=[], commands=["ls"], max_seconds=1), model=ScriptedModel(tk.script),
                       executor=ex, approver=ScriptedApprover([]), clock=__import__("time").monotonic,
                       started_at=__import__("time").monotonic() - 0.0)
        res = [s for s in tr["steps"] if s["type"] == "tool_result"][-1]
        self.assertEqual(tr["status"], "budget_exceeded")
        self.assertEqual((res["executed"], res["execution"]), (False, "not_started"))
        self.assertEqual(d.run_requests, [])

    def test_wall_clock_offsets_have_no_effect(self):
        import time as real_time
        for offset in (-3600.0, -2.0, 2.0, 3600.0):
            d = FakeDaemon()
            ex = self.started(d)
            with mock.patch.object(real_time, "time", lambda o=offset: real_time.monotonic() + o):
                ex.invoke(Invocation("shell", argv=("ls",)), 5.0)
            self.assertAlmostEqual(d.run_requests[-1]["timeout"], 5.0, delta=0.5)

    def test_slow_reply_ends_at_the_watchdog_and_marks_the_instance_dead(self):
        class SlowReply(FakeDaemon):
            def run(self, args, allowance, **kw):
                if args[0] == "exec" and "--ready" in args:
                    kw["late_stdin"]()  # the request is sent...
                    while allowance.remaining() > 0:  # ...and the helper never answers
                        time.sleep(0.02)
                    raise ExecutorTimeout("injected: no reply")
                return super().run(args, allowance, **kw)
        d = SlowReply()
        ex = self.started(d)
        t0 = time.monotonic()
        with self.assertRaises(ExecutorTimeout):
            ex.invoke(Invocation("shell", argv=("ls",)), 0.3)
        self.assertLess(time.monotonic() - t0, 0.3 + sb.WATCHDOG_GRACE_S + 0.4)  # one deadline + one grace, no more
        with self.assertRaises(ExecutorLost):
            ex.invoke(Invocation("shell", argv=("ls",)), 5)


class HelperFailureClassification(Base):
    """'The request was not sent' has several causes. Only a really passed deadline is a budget outcome."""

    def shell(self, ex, seconds=5.0):
        return ex.invoke(Invocation("shell", argv=("ls",)), seconds)

    def test_a_helper_that_exits_early_with_ample_time_is_infrastructure_not_a_deadline(self):
        d = FakeDaemon()
        ex = self.started(d)
        d.helper_exits_early = 2
        with self.assertRaises(ExecutorLost) as cm:
            self.shell(ex, 5.0)
        self.assertIn("before it was ready", str(cm.exception))
        self.assertEqual((ex.dispatch_state, d.run_requests, d.late_calls), ("not_started", [], 0))
        with self.assertRaises(ExecutorLost):               # and the instance is no longer trusted
            self.shell(ex, 5.0)

    def test_early_helper_exit_in_a_run_is_an_error_trace_that_names_the_cause(self):
        d = FakeDaemon()
        ex = self.executor(d)
        orig = ex.invoke

        def dying(inv, t):
            d.helper_exits_early = 2
            return orig(inv, t)
        ex.invoke = dying
        tk = task([call("shell", command="ls")])
        tr = run_agent(task=tk, policy=policy(require_approval=[], commands=["ls"], max_seconds=30),
                       model=ScriptedModel(tk.script), executor=ex, approver=ScriptedApprover([]),
                       clock=time.monotonic, started_at=time.monotonic())
        self.assertEqual(tr["status"], "error")               # never budget_exceeded
        self.assertIn("before it was ready", tr["stop_reason"])
        self.assertEqual(d.run_requests, [])

    def test_helper_exit_after_the_deadline_has_really_passed_is_a_deadline(self):
        d = FakeDaemon()
        ex = self.started(d)
        d.helper_exits_early = 2
        d.ready_delay = 0.3                                    # the helper took longer than the whole budget to die
        with self.assertRaises(ExecutorTimeout):
            self.shell(ex, 0.2)
        self.assertEqual(ex.dispatch_state, "not_started")

    def test_a_malformed_handshake_is_a_protocol_error_and_nothing_was_sent(self):
        class BadHeader(FakeDaemon):
            def run(self, args, allowance, **kw):
                if args[0] == "exec" and "--ready" in args:
                    raise sb.HelperProtocolError("garbage header")
                return super().run(args, allowance, **kw)
        d = BadHeader()
        ex = self.started(d)
        with self.assertRaises(ExecutorLost) as cm:
            self.shell(ex)
        self.assertIn("handshake was malformed", str(cm.exception))
        self.assertEqual((ex.dispatch_state, d.run_requests), ("not_started", []))

    def test_prepared_but_not_delivered_is_uncertain_and_infrastructure(self):
        class Undelivered(FakeDaemon):
            def run(self, args, allowance, handoff=None, late_stdin=None, **kw):
                if args[0] == "exec" and "--ready" in args:
                    late_stdin()                                # the request was built...
                    handoff.ready, handoff.prepared, handoff.written = True, True, False   # ...but the pipe broke
                    return _res(1, err="exec failed")
                return super().run(args, allowance, late_stdin=late_stdin, handoff=handoff, **kw)
        d = Undelivered()
        ex = self.started(d)
        with self.assertRaises(ExecutorLost) as cm:
            self.shell(ex)
        self.assertIn("fully delivered", str(cm.exception))
        self.assertEqual(ex.dispatch_state, "uncertain")        # it may have partly arrived: never claim 'not started'

    def test_a_helper_confirmed_expiry_is_a_deadline_with_nothing_started(self):
        d = FakeDaemon()
        ex = self.started(d)
        d.exec_override = lambda req: _res(0, json.dumps({"ok": True, "executed": False, "expired": True, "error": "x"}))
        with self.assertRaises(ExecutorTimeout):
            self.shell(ex)
        self.assertEqual(ex.dispatch_state, "not_started")      # the helper itself says it spawned nothing

    def test_the_sent_state_is_uncertain_exactly_when_a_request_was_prepared(self):
        d = FakeDaemon()
        ex = self.started(d)
        self.assertTrue(self.shell(ex).ok)
        self.assertEqual((ex.dispatch_state, d.late_calls), ("uncertain", 1))   # one handshake, one request


class Deadline(Base):
    def test_shared_allowance_never_resets_per_subprocess(self):
        d = FakeDaemon()
        ex = self.executor(d)
        ex.start(RUN, 5.0)
        ex.seed({"a": "b"}, 5.0)
        lefts = [left for _, _, left in d.calls]
        self.assertTrue(all(0 < x <= 5.0 for x in lefts))
        start_calls = lefts[:4]  # the four docker calls of start(); seed() gets its own allowance
        self.assertEqual(start_calls, sorted(start_calls, reverse=True))

    def test_zero_allowance_makes_no_docker_call(self):
        d = FakeDaemon()
        with self.assertRaises(ExecutorTimeout):
            self.executor(d).start(RUN, 0.0)
        self.assertEqual(d.calls, [])

    def test_timeout_during_start_is_budget_exceeded_and_cleans_up(self):
        d = FakeDaemon()
        d.lose_create_reply = True
        clock = FakeClock()
        tk = task([call("read_file", path="a")])
        ex = self.executor(d)
        tr = run_agent(task=tk, policy=policy(), model=ScriptedModel(tk.script), executor=ex,
                       approver=ScriptedApprover([]), clock=clock, started_at=clock())
        self.assertEqual(tr["status"], "budget_exceeded")
        self.assertEqual(d.containers, {})
        self.assertTrue(tr["sandbox"] is None or tr["sandbox"]["removed"])

    def test_timeout_during_invoke_is_budget_exceeded(self):
        d = FakeDaemon()
        clock = FakeClock()
        tk = task([call("read_file", path="a"), call("read_file", path="b")])
        ex = self.executor(d)

        def boom(req):
            if req["op"] == "read":
                raise ExecutorTimeout("slow")
            return d._helper(req)
        d.exec_override = boom
        tr = run_agent(task=tk, policy=policy(), model=ScriptedModel(tk.script), executor=ex,
                       approver=ScriptedApprover([]), clock=clock, started_at=clock())
        self.assertEqual(tr["status"], "budget_exceeded")
        self.assertEqual(d.containers, {})
        self.assertEqual(types(tr).count("tool_call"), 1)


class ThroughController(Base):
    def go(self, script, daemon=None, pol=None, approver=None, files=None):
        d = daemon or FakeDaemon()
        clock = FakeClock()
        tk = task(script, files)
        tr = run_agent(task=tk, policy=pol or policy(), model=ScriptedModel(tk.script), executor=self.executor(d),
                       approver=approver or ap.NoInteractiveApprover(), clock=clock, started_at=clock())
        return tr, d

    def test_failed_read_then_valid_read_and_cleanup(self):
        tr, d = self.go([call("read_file", path="nope"), call("read_file", path="a.txt")], files={"a.txt": "hi"})
        res = [s for s in tr["steps"] if s["type"] == "tool_result"]
        self.assertEqual([(r["ok"], r["executed"]) for r in res], [(False, True), (True, True)])
        self.assertEqual(res[1]["result"], "hi")
        self.assertEqual((tr["status"], tr["executor"]["name"], tr["executor"]["simulated"]), ("completed", "docker", False))
        self.assertEqual(d.containers, {})

    def test_seed_failure_stops_before_first_turn(self):
        d = FakeDaemon()
        d.exec_override = lambda req: (_res(0, json.dumps({"ok": False, "error": "x: No space left on workspace"}))
                                       if req["op"] == "seed" else d._helper(req))
        tr, _ = self.go([call("read_file", path="a")], daemon=d, files={"a": "b"})
        self.assertEqual(tr["status"], "error")
        self.assertEqual(types(tr), ["error"])
        self.assertIn("could not seed", tr["stop_reason"])
        self.assertEqual(d.containers, {})

    def test_protocol_corruption_is_run_error_not_tool_result(self):
        d = FakeDaemon()
        d.exec_override = lambda req: (_res(0, b"garbage") if req["op"] == "write" else d._helper(req))
        tr, _ = self.go([call("write_file", path="a", content="b"), call("read_file", path="a")], daemon=d)
        self.assertEqual(tr["status"], "error")
        self.assertNotIn("tool_result", types(tr))
        self.assertEqual(d.containers, {})

    def test_approved_shell_dispatches_the_approved_invocation_once(self):
        pol = policy(require_approval=["shell"], commands=["ls"])
        appr = ScriptedApprover([ap.APPROVED])
        tr, d = self.go([call("shell", command="ls -l 'a b'"), call("read_file", path="a")], pol=pol,
                        approver=appr, files={"a": "x"})
        res = [s for s in tr["steps"] if s["type"] == "tool_result"]
        self.assertEqual([(r["ok"], r["executed"]) for r in res], [(True, True), (True, True)])
        self.assertEqual(res[0]["exit_code"], 0)
        self.assertEqual(appr.requests[0].invocation.argv, ("ls", "-l", "a b"))
        self.assertEqual(d.run_requests[0]["argv"], ["ls", "-l", "a b"])
        self.assertEqual(tr["status"], "completed")

    def test_unapproved_shell_never_reaches_the_helper(self):
        pol = policy(require_approval=["shell"], commands=["ls"])
        for approver in (ap.NoInteractiveApprover(), ScriptedApprover([ap.DECLINED]), ScriptedApprover([ap.EOF_])):
            tr, d = self.go([call("shell", command="ls"), call("shell", command="rm -rf /"),
                             call("shell", command="ls; id"), call("shell", command="/bin/ls")], pol=pol, approver=approver)
            self.assertEqual(d.run_requests, [])
            self.assertEqual(tr["status"], "completed")
    def test_noninteractive_approval_gate_does_no_work(self):
        pol = policy(require_approval=["write_file"])
        tr, d = self.go([call("write_file", path="x", content="y"), call("read_file", path="x")], pol=pol)
        self.assertNotIn("x", d.files)
        self.assertEqual(self.ops(d), ["preflight", "read"])  # no seed files: no seed round trip
        self.assertIn("approval", types(tr))

    def test_blocked_write_leaves_workspace_untouched(self):
        tr, d = self.go([call("write_file", path="a.txt", content="evil")], pol=policy(allowed=["read_file"]),
                         files={"a.txt": "orig"})
        self.assertEqual(d.files["a.txt"], "orig")


if __name__ == "__main__":
    unittest.main()
