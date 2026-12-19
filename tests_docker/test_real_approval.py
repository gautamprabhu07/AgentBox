"""Real CLI + real Docker + real pseudo-terminals: human approval, cancellation, deadlines.

    python3 -I -W error::ResourceWarning -m unittest discover -s tests_docker -t . -v
"""
import json
import os
import signal
import subprocess
import time
import unittest

from agentbox_core.dockerio import Allowance, DockerCli
from agentbox_core.policy import Invocation
from tests_docker.test_real_docker import LAUNCHER, READY, RealBase, call
from tests_pty.harness import PtySession

POLICY = """tools:
  allowed: [read_file, write_file, shell]
  shell:
    allowed_commands: [python3, echo, ls, cat]
  require_approval: [shell, write_file]
budget:
  max_tool_calls: 30
  max_seconds: 120
"""
TIMINGS = []


def sh(c):
    return call("shell", command=c)


def pyc(code):
    import shlex
    return sh("python3 -c " + shlex.quote(code))


class ApprovalBase(RealBase):
    def prepare(self, script, files=None, policy=POLICY, max_seconds=None, name="trace.json"):
        task = os.path.join(self.cwd, "task.json")
        with open(task, "w") as fh:
            json.dump({"task": "t", "workspace_files": files or {}, "script": script}, fh)
        with open(os.path.join(self.cwd, "policy.yaml"), "w") as fh:
            fh.write(policy if max_seconds is None else policy.replace("max_seconds: 120", f"max_seconds: {max_seconds}"))
        return [LAUNCHER, "run", "--task", "task.json", "--policy", "policy.yaml", "--out", name]

    def pty(self, argv, **kw):
        s = PtySession(argv, cwd=self.cwd, **kw)
        self.addCleanup(s.close)
        return s

    def trace(self, name="trace.json", cwd=None):
        with open(os.path.join(cwd or self.cwd, name)) as fh:
            tr = json.load(fh)
        if tr.get("sandbox"):
            self.run_ids.append(tr["sandbox"]["run_id"])
        return tr

    def approvals(self, tr):
        return [s for s in tr["steps"] if s["type"] == "approval"]

    def no_client_left(self, run_id):
        """No process anywhere still mentions this run (Docker clients were reaped)."""
        needle = run_id.encode()
        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as fh:
                    if needle in fh.read():
                        return False
            except OSError:
                continue
        return True


class InteractiveSession(ApprovalBase):
    def test_real_human_decisions_bound_to_each_call(self):
        script = [pyc("print(6 * 7)"), call("write_file", path="notes/out.txt", content="approved content\n"),
                  call("read_file", path="notes/out.txt"), call("write_file", path="evil.txt", content="EVIL"),
                  call("read_file", path="evil.txt"), pyc("open('DENIED_MARK', 'w').write('x')"), sh("ls -A")]
        argv = self.prepare(script)
        out_path = os.path.join(self.cwd, "stdout.txt")
        s = self.pty(argv, stdout_path=out_path)
        t0 = time.monotonic()
        for n, answer in enumerate(["yes {c}", "yes {c}", "n", "n", "yes {c}"], 1):
            code = s.next_prompt(n)
            if n == 1:
                self.assertIn('arg[2]  "print(6 * 7)"', s.buf)
                self.assertIn("arbitrary code", s.buf)
            if n == 2:
                self.assertIn('"notes/out.txt"', s.buf)
                self.assertIn('"approved content\\n"', s.buf)
            s.send(answer.format(c=code) + "\n")
        self.assertEqual(s.wait_exit(90), 0)
        TIMINGS.append(("interactive session: 7 calls, 5 human answers", time.monotonic() - t0))
        tr = self.trace()
        self.assertEqual(tr["status"], "completed")
        res = [s_ for s_ in tr["steps"] if s_["type"] == "tool_result"]
        self.assertEqual(res[0]["result"], "42\n")
        self.assertTrue(res[1]["ok"] and res[1]["result"].startswith("Wrote 17 bytes"))
        self.assertEqual(res[2]["result"], "approved content\n")          # the approved write is really there
        self.assertEqual((res[3]["executed"], res[3]["ok"]), (False, False))  # denied write ran nothing
        self.assertFalse(res[4]["ok"])                                    # ... and left no file behind
        self.assertIn("No such file", res[4]["result"])
        self.assertEqual(res[5]["executed"], False)
        self.assertEqual(res[6]["result"], "notes\n")                     # no DENIED_MARK, no evil.txt
        self.assertEqual([a["outcome"] for a in self.approvals(tr)], ["approved", "approved", "declined", "declined", "approved"])
        self.assertEqual(tr["calls_used"], 7)                              # one slot per attempt, approvals cost none
        for a in self.approvals(tr):
            res_for = [r for r in res if r["call_id"] == a["call_id"]]
            self.assertEqual(len(res_for), 1)                              # one result per approval, same call id
            self.assertIsInstance(a["approval_wait_ms"], int)
        self.assertEqual(self.approvals(tr)[2]["detail"], "denied by operator")
        blob = json.dumps(tr)
        self.assertNotIn("yes ", blob)                                     # no keystrokes in the trace
        with open(out_path) as fh:
            self.assertEqual(fh.read(), "")                                # stdout carries no prompt text
        self.assertTrue(tr["sandbox"]["removed"])

    def test_refusals_and_expiry_in_one_interactive_run(self):
        script = [sh("echo blank"), sh("echo nocode"), sh("echo eof"), sh("rm -rf /"), sh("echo expires"),
                  call("read_file", path="a.txt")]
        argv = self.prepare(script, files={"a.txt": "x"}, max_seconds=22)
        s = self.pty(argv)
        t0 = time.monotonic()
        s.next_prompt(1)
        s.send("\n")
        s.next_prompt(2)
        s.send("yes\n")
        s.next_prompt(3)
        s.send(b"\x04")
        s.next_prompt(4)      # the blocked `rm` was never offered: the 4th prompt is the one that will expire
        self.assertEqual(s.prompts(), 4)
        code = None
        rc = s.wait_exit(60)
        wall = time.monotonic() - t0
        TIMINGS.append(("approval left unanswered, max_seconds=22 (wall incl. teardown)", wall))
        TIMINGS.append(("   seconds over max_seconds", wall - 22))
        self.assertEqual(rc, 0)
        tr = self.trace()
        self.assertEqual(tr["status"], "budget_exceeded")
        self.assertEqual([a["outcome"] for a in self.approvals(tr)], ["declined", "declined", "eof", "expired"])
        self.assertEqual([a.get("detail") for a in self.approvals(tr)][:3],
                         ["invalid response", "invalid response", "end of input"])
        self.assertEqual(types_count(tr, "tool_call"), 5)                 # `read_file` after the expiry never ran
        self.assertFalse(any(r["executed"] for r in tr["steps"] if r["type"] == "tool_result"))
        self.assertLess(wall - 22, 2.5)
        self.assertTrue(tr["sandbox"]["removed"])

    def test_piped_yes_and_no_terminal_never_execute_anything(self):
        script = [pyc("open('PIPED_MARK', 'w').write('ran')"), call("read_file", path="PIPED_MARK")]
        argv = self.prepare(script)
        s = self.pty(argv, stdin_data=b"yes\nyes\nyes AAAA\ny\n")      # a controlling terminal exists, stdin is a pipe
        self.assertEqual(s.wait_exit(60), 0)
        self.assertNotIn("approval needed", s.buf)
        tr = self.trace()
        a = self.approvals(tr)
        self.assertEqual((a[0]["outcome"], a[0]["detail"]), ("unavailable", "stdin is not a terminal"))
        res = [r for r in tr["steps"] if r["type"] == "tool_result"]
        self.assertEqual((res[0]["executed"], res[1]["ok"]), (False, False))  # PIPED_MARK was never created
        self.assertEqual(tr["status"], "completed")
        argv = self.prepare(script, name="trace2.json")
        p = subprocess.run(argv, cwd=self.cwd, stdin=subprocess.DEVNULL, start_new_session=True,
                           capture_output=True, text=True, timeout=90)
        tr2 = self.trace("trace2.json")
        self.assertEqual((p.returncode, p.stdout), (0, ""))
        self.assertEqual(self.approvals(tr2)[0]["outcome"], "unavailable")
        self.assertFalse([r for r in tr2["steps"] if r["type"] == "tool_result"][1]["ok"])

    def test_dangerous_looking_content_is_shown_escaped_and_written_unchanged(self):
        content = "\x1b[2J\x1b]0;pwned\x07 \u202eevil\nsecond line\n"
        script = [call("write_file", path="odd name.txt", content=content), call("read_file", path="odd name.txt")]
        s = self.pty(self.prepare(script))
        code = s.next_prompt(1)
        self.assertNotIn(b"\x1b", s.raw)
        self.assertNotIn("\u202e".encode(), s.raw)
        self.assertIn("\\x1b[2J", s.buf)
        s.send(f"yes {code}\n")
        self.assertEqual(s.wait_exit(60), 0)
        res = [r for r in self.trace()["steps"] if r["type"] == "tool_result"]
        self.assertEqual(res[1]["result"], content)  # what was approved is exactly what was written


class Cancellation(ApprovalBase):
    def _wait_started(self, marker, limit=60):
        """Observe (not sleep) that the sandboxed command is really running: poll its container."""
        cli = DockerCli()
        end = time.monotonic() + limit
        while time.monotonic() < end:
            r = cli.run(["ps", "-q", "--filter", "label=org.agentbox.sandbox=1"], Allowance(20))
            ids = r.stdout.decode().split()
            if len(ids) == 1:
                e = cli.run(["exec", ids[0], "/bin/ls", "/work"], Allowance(20))
                if marker.encode() in e.stdout:
                    return ids[0]
            time.sleep(0.25)
        self.fail("command never started")

    def run_cancel_in_command(self, sig):
        script = [pyc("open('started', 'w').write('1')\nimport time\ntime.sleep(60)"), sh("echo SHOULD_NOT_RUN")]
        pol = POLICY.replace("require_approval: [shell, write_file]", "require_approval: []")
        argv = self.prepare(script, policy=pol)
        p = subprocess.Popen(argv, cwd=self.cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
        try:
            self._wait_started("started")
            t0 = time.monotonic()
            p.send_signal(sig)
            out, err = p.communicate(timeout=60)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
        elapsed = time.monotonic() - t0
        return p.returncode, elapsed, self.trace()

    def check_cancelled_command(self, rc, elapsed, tr, expected_rc, name):
        TIMINGS.append((f"{name} during a running command: signal -> exit incl. teardown", elapsed))
        self.assertEqual(rc, expected_rc)
        self.assertEqual(tr["status"], "stopped")
        self.assertIn(name, tr["stop_reason"])
        res = [r for r in tr["steps"] if r["type"] == "tool_result"]
        self.assertEqual(len(res), 1)
        self.assertEqual((res[0]["executed"], res[0]["execution"], res[0]["interrupted"]), (True, "uncertain", True))
        self.assertEqual(sum(1 for s in tr["steps"] if s["type"] == "tool_call"), 1)  # no later turn
        self.assertNotIn("SHOULD_NOT_RUN", json.dumps(tr))
        self.assertTrue(tr["sandbox"]["removed"])
        self.assertEqual(tr["interrupt"]["by"], name)
        self.assertEqual([s["step"] for s in tr["steps"]], list(range(1, len(tr["steps"]) + 1)))
        self.assertTrue(self.no_client_left(tr["sandbox"]["run_id"]))
        self.assertLess(elapsed, 5.0)

    def test_sigint_during_a_running_command(self):
        rc, el, tr = self.run_cancel_in_command(signal.SIGINT)
        self.check_cancelled_command(rc, el, tr, 130, "SIGINT")

    def test_sigterm_during_a_running_command(self):
        rc, el, tr = self.run_cancel_in_command(signal.SIGTERM)
        self.check_cancelled_command(rc, el, tr, 143, "SIGTERM")

    def run_cancel_in_approval(self, sig):
        script = [sh("echo never"), sh("echo later")]
        s = self.pty(self.prepare(script))
        s.next_prompt(1)
        t0 = time.monotonic()
        s.signal(sig)
        rc = s.wait_exit(60)
        return rc, time.monotonic() - t0, self.trace(), s

    def test_sigint_during_approval_wait(self):
        rc, el, tr, s = self.run_cancel_in_approval(signal.SIGINT)
        TIMINGS.append(("SIGINT during approval wait: signal -> exit incl. teardown", el))
        self.assertEqual(rc, 130)
        self.check_stopped_in_approval(tr, "SIGINT")

    def test_sigterm_during_approval_wait(self):
        rc, el, tr, s = self.run_cancel_in_approval(signal.SIGTERM)
        TIMINGS.append(("SIGTERM during approval wait: signal -> exit incl. teardown", el))
        self.assertEqual(rc, 143)
        self.check_stopped_in_approval(tr, "SIGTERM")

    def check_stopped_in_approval(self, tr, name):
        self.assertEqual(tr["status"], "stopped")
        self.assertEqual([a["outcome"] for a in self.approvals(tr)], ["cancelled"])
        self.assertEqual(sum(1 for s in tr["steps"] if s["type"] == "tool_call"), 1)
        res = [r for r in tr["steps"] if r["type"] == "tool_result"]
        self.assertEqual((len(res), res[0]["executed"]), (1, False))
        self.assertTrue(tr["sandbox"]["removed"])
        self.assertTrue(self.no_client_left(tr["sandbox"]["run_id"]))

    def test_overlapping_runs_one_waiting_one_finishing_then_cancelled(self):
        a_dir = os.path.join(self._t.name, "A")
        b_dir = os.path.join(self._t.name, "B")
        for d in (a_dir, b_dir):
            os.mkdir(d)

        def prep(d, script, policy, files):
            with open(os.path.join(d, "task.json"), "w") as fh:
                json.dump({"task": "t", "workspace_files": files, "script": script}, fh)
            with open(os.path.join(d, "policy.yaml"), "w") as fh:
                fh.write(policy)
            return [LAUNCHER, "run", "--task", "task.json", "--policy", "policy.yaml", "--out", "trace.json"]
        a = PtySession(prep(a_dir, [sh("echo A-never")], POLICY, {"shared.txt": "A data"}), cwd=a_dir)
        self.addCleanup(a.close)
        a.next_prompt(1)                                    # A is parked at a human prompt
        nopol = POLICY.replace("require_approval: [shell, write_file]", "require_approval: []")
        pb = subprocess.run(prep(b_dir, [call("read_file", path="shared.txt"), sh("cat shared.txt"),
                                         call("read_file", path="shared.txt")], nopol, {"shared.txt": "B data"}),
                            cwd=b_dir, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90)
        self.assertEqual(pb.returncode, 0, pb.stderr)
        self.assertIsNone(a.status)                         # A is still waiting
        tb = self.trace(cwd=b_dir)
        self.assertEqual(tb["status"], "completed")
        self.assertEqual([r["result"] for r in tb["steps"] if r["type"] == "tool_result"], ["B data", "B data", "B data"])
        a.signal(signal.SIGTERM)
        self.assertEqual(a.wait_exit(60), 143)
        ta = self.trace(cwd=a_dir)
        self.assertEqual(ta["status"], "stopped")
        self.assertNotEqual(ta["sandbox"]["container_id"], tb["sandbox"]["container_id"])
        self.assertTrue(ta["sandbox"]["removed"] and tb["sandbox"]["removed"])
        self.assertNotIn("A data", json.dumps(tb))


class ShellScopeAndDeadline(RealBase):
    def test_dispatcher_checks_are_initial_launch_only_and_the_filter_is_the_boundary(self):
        # an allowed interpreter can replace itself with a launcher the dispatcher would never start...
        ex = self.started()
        got = ex.invoke(Invocation("shell", argv=("python3", "-c", "import os; os.execv('/bin/sh', ['sh', '-c', 'echo from-sh'])")), 30)
        self.assertEqual((got.ok, got.text), (True, "from-sh\n"))
        # ... but it is still the same single filtered process: it cannot create another one.
        got = ex.invoke(Invocation("shell", argv=("python3", "-c", "import os; os.execv('/bin/sh', ['sh', '-c', 'echo a | cat'])")), 30)
        self.assertFalse(got.ok)
        self.assertNotIn("a\n", got.text.split("Error")[0])
        # and the initial-launch check itself still declines such programs directly
        got = ex.invoke(Invocation("shell", argv=("sh", "-c", "echo x")), 30)
        self.assertEqual((got.ok, got.executed), (False, False))

    def test_near_deadline_command_that_fits_is_not_cut_short_but_one_that_does_not_is(self):
        ex = self.started()
        t0 = time.monotonic()
        got = ex.invoke(Invocation("shell", argv=("python3", "-c", "import time; time.sleep(2.0); print('finished')")), 4.0)
        fits = time.monotonic() - t0
        self.assertEqual((got.ok, got.text), (True, "finished\n"))     # startup delay is charged, but a command that fits is never cut short
        from agentbox_core.errors import ExecutorTimeout
        t0 = time.monotonic()
        with self.assertRaises(ExecutorTimeout) as cm:
            ex.invoke(Invocation("shell", argv=("python3", "-c", "print('began', flush=True); import time; time.sleep(30)")), 1.5)
        over = time.monotonic() - t0
        TIMINGS.append(("command that fits a 4.0 s budget (2.0 s sleep) finished at", fits))
        TIMINGS.append(("command that cannot fit a 1.5 s budget: invoke() returned after", over))
        self.assertEqual(cm.exception.detail, "began\n")                # it had really started
        self.assertLess(over, 1.5 + 1.0)
        with self.assertRaises(Exception):                              # an instance that timed out is never dispatched to again
            ex.invoke(Invocation("shell", argv=("echo", "x")), 30)


def types_count(tr, kind):
    return sum(1 for s in tr["steps"] if s["type"] == kind)


def tearDownModule():
    print("\n--- approval/cancellation measured wall times (parent process) ---")
    for label, secs in TIMINGS:
        print(f"{secs:7.2f}s  {label}")


if __name__ == "__main__":
    unittest.main()
