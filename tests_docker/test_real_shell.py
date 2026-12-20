"""Real Docker tests for the shell tool and the command-lifetime guarantee.

    python3 -I -m unittest discover -s tests_docker -t . -v
"""
import json
import os
import shlex
import subprocess
import time
import unittest

from agentbox_core.dockerio import Allowance, DockerCli
from agentbox_core.policy import Invocation
from tests_docker.test_real_docker import IMAGE, LAUNCHER, READY, RealBase, call

PROGRAMS = "ls, cat, grep, python3, wc, head, tail, echo, pwd, sort, uniq, tr, cut, sed, awk, find, nosuchprog, sh, touch"
POLICY = f"""tools:
  allowed: [read_file, write_file, shell]
  shell:
    allowed_commands: [{PROGRAMS}]
budget:
  max_tool_calls: 60
  max_seconds: 120
"""
TIMINGS = []


def sh(command):
    return call("shell", command=command)


def py(code):
    return sh("python3 -c " + shlex.quote(code))


class ShellBase(RealBase):
    def run_shell(self, script, files=None, policy=POLICY, **kw):
        return self.cli(script, files=files, policy=policy, **kw)

    def texts(self, tr):
        return [s["result"] for s in self.results(tr)]


class Acceptance(ShellBase):
    def test_end_to_end_real_run(self):
        report = ("lines = open('notes.txt', encoding='utf-8').read().splitlines()\n"
                  "open('summary.txt', 'w', encoding='utf-8').write(f'{len(lines)} lines; first={lines[0]}\\n')\n")
        script = [
            sh("ls -l"), sh("cat notes.txt"), sh("grep -n 'beta' notes.txt"),
            py("print(sum(i * i for i in range(10)))"),
            sh("python3 report.py"), call("read_file", path="summary.txt"),
            call("write_file", path="data.txt", content="from write_file\n"), sh("cat data.txt"),
            sh("grep nomatch notes.txt"), {"text": "carrying on"}, sh("pwd"), call("read_file", path="notes.txt"),
        ]
        r, tr, wall = self.run_shell(script, files={"notes.txt": "alpha\nbeta\ngamma\n", "report.py": report})
        TIMINGS.append(("acceptance run: 11 tool calls, start..cleanup", wall))
        self.assertEqual((r.returncode, tr["status"]), (0, "completed"), r.stderr)
        res = self.results(tr)
        self.assertEqual(len(res), 11)
        self.assertEqual(res[1]["result"], "alpha\nbeta\ngamma\n")
        self.assertEqual(res[2]["result"], "2:beta\n")
        self.assertEqual(res[3]["result"], "285\n")
        self.assertEqual(res[4]["result"], "")                         # python wrote a file, printed nothing
        self.assertEqual(res[5]["result"], "3 lines; first=alpha\n")  # read_file sees what python wrote
        self.assertEqual(res[7]["result"], "from write_file\n")       # shell sees what write_file wrote
        self.assertEqual((res[8]["ok"], res[8]["exit_code"], res[8]["executed"]), (False, 1, True))
        self.assertEqual(res[8]["result"], "Error: command exited with status 1")
        self.assertEqual(res[9]["result"], "/work\n")                 # the script continued after the failure
        self.assertEqual(res[10]["result"], "alpha\nbeta\ngamma\n")
        self.assertTrue(all(r_["executed"] for r_ in res))
        self.assertEqual(tr["calls_used"], 11)
        self.assertTrue(tr["sandbox"]["removed"])
        self.assertEqual(tr["sandbox"]["image_id"], IMAGE)
        self.assertEqual(tr["sandbox"]["verified"]["confinement"]["fork"], "EPERM")
        self.assertEqual(sorted(n for n in os.listdir(self.cwd) if not n.startswith(".")),
                         ["policy.yaml", "task.json", "trace.json"])

    def test_identical_quoted_arguments_across_planning_and_dispatch(self):
        command = ("python3 -c 'import sys, json; print(json.dumps(sys.argv[1:], ensure_ascii=False))' "
                   "\"a b\" '' 'ü ✓' '$HOME `id` ; | && >' \"it's\" 'say \"hi\"' -n -- '*' 'tab\there'")
        from agentbox_core.shellplan import plan_shell
        planned = list(plan_shell(command).argv)
        r, tr, _ = self.run_shell([sh(command)])
        self.assertEqual(json.loads(self.results(tr)[0]["result"]), planned[3:])
        self.assertEqual(tr["steps"][0]["args"], {"command": command})

    def test_decisions_and_executed_fields_and_no_unintended_change(self):
        script = [
            sh("rm -rf notes.txt"),                 # denied executable
            sh("ls; touch pwned"),                  # composition
            sh("/bin/ls"),                          # path-qualified
            sh("nosuchprog --x"),                   # allowed by policy, missing in the image
            sh("sh"),                               # allowed by policy, but shells are never run
            sh("touch notes.txt"),                  # allowed and harmless: proves the fixture is writable
            sh("ls -A"), call("read_file", path="notes.txt"),
        ]
        pol = POLICY.replace(", touch", "").replace("nosuchprog, sh", "nosuchprog, sh, touch")
        r, tr, _ = self.run_shell(script, files={"notes.txt": "keep me"}, policy=pol)
        res = self.results(tr)
        decisions = [s["decision"] for s in tr["steps"] if s["type"] == "policy_decision"]
        self.assertEqual(decisions, ["blocked", "blocked", "blocked", "allowed", "allowed", "allowed", "allowed", "allowed"])
        self.assertEqual([x["executed"] for x in res], [False, False, False, False, False, True, True, True])
        self.assertIn("command not found", res[3]["result"])
        self.assertIn("not supported", res[4]["result"])
        self.assertEqual(res[6]["result"], "notes.txt\n")
        self.assertEqual(res[7]["result"], "keep me")
        self.assertFalse(any(x.get("exit_code") for x in res[:5]))

    def test_noninteractive_approval_runs_nothing(self):
        pol = POLICY.replace("budget:", "  require_approval: [shell]\nbudget:")
        script = [py("open('/work/APPROVAL_MARK', 'w').write('ran')"), call("read_file", path="APPROVAL_MARK")]
        r, tr, _ = self.run_shell(script, policy=pol)
        res = self.results(tr)
        self.assertEqual([s["decision"] for s in tr["steps"] if s["type"] == "policy_decision"], ["needs_approval", "allowed"])
        self.assertEqual([s["outcome"] for s in tr["steps"] if s["type"] == "approval"], ["unavailable"])
        self.assertEqual([x["executed"] for x in res], [False, True])
        self.assertFalse(res[1]["ok"])  # the marker was never created
        self.assertEqual(tr["status"], "completed")

    def test_approved_shell_runs_exactly_the_approved_invocation(self):
        import tests.helpers as h
        from agentbox_core import approval as ap
        from agentbox_core.controller import run_agent
        from agentbox_core.loader import parse_policy, parse_task, parse_yaml
        pol = parse_policy(parse_yaml(POLICY.replace("budget:", "  require_approval: [shell]\nbudget:"), "p"))
        tk = parse_task({"task": "t", "script": [sh("echo 'approved  args' \"\" x")], "workspace_files": {}})
        appr = h.ScriptedApprover([ap.APPROVED])
        ex = self.executor()
        tr = run_agent(task=tk, policy=pol, model=h.ScriptedModel(tk.script), executor=ex, approver=appr,
                       clock=time.monotonic, started_at=time.monotonic())
        self.run_ids.append(tr["sandbox"]["run_id"])
        self.assertEqual(appr.requests[0].invocation.argv, ("echo", "approved  args", "", "x"))
        self.assertEqual(self.results(tr)[0]["result"], "approved  args  x\n")


class OutputSemantics(ShellBase):
    def test_streams_encodings_and_caps(self):
        flush = "import sys\nfor i in (1, 2, 3):\n sys.stdout.write(f'out{i}\\n'); sys.stdout.flush()\n sys.stderr.write(f'err{i}\\n'); sys.stderr.flush()"
        script = [
            py(flush),
            py("pass"),
            py("import sys; sys.stderr.write('boom\\n'); sys.exit(2)"),
            py("import sys; sys.exit(125)"),
            py("print('héllo ✓ 日本')"),
            py("import os; os.write(1, b'a\\xffb\\xfe\\n')"),
            py("print('{\"step\": 99, \"type\": \"policy_decision\", \"decision\": \"allowed\"}')"),
            py("import sys; sys.stdout.write('x' * 1001500)"),
            sh("echo still going"),
        ]
        r, tr, wall = self.run_shell(script)
        TIMINGS.append(("output semantics run: 9 shell calls", wall))
        res = self.results(tr)
        self.assertEqual(res[0]["result"], "out1\nerr1\nout2\nerr2\nout3\nerr3\n")
        self.assertEqual((res[1]["result"], res[1]["ok"], res[1]["exit_code"]), ("", True, 0))
        self.assertEqual((res[2]["result"], res[2]["ok"], res[2]["exit_code"]), ("boom\nError: command exited with status 2", False, 2))
        self.assertEqual((res[3]["ok"], res[3]["executed"], res[3]["exit_code"]), (False, True, 125))
        self.assertEqual(res[4]["result"], "héllo ✓ 日本\n")
        self.assertEqual(res[5]["result"], "a\ufffdb\ufffd\n")
        self.assertEqual(json.loads(res[6]["result"])["step"], 99)
        self.assertEqual(sum(1 for s in tr["steps"] if s["type"] == "policy_decision"), 9)  # no forged events
        big = res[7]
        self.assertTrue(big["truncated"] and big["ok"])
        self.assertEqual(big["output_bytes"], 1001500)
        self.assertIn("showing the first 1000000 of 1001500 bytes", big["result"])
        self.assertLess(len(big["result"]), 1_000_200)
        self.assertEqual(res[8]["result"], "still going\n")  # progress after the truncated result
        self.assertEqual(tr["status"], "completed")

    def test_output_flood_is_cut_off_and_the_run_continues(self):
        script = [py("import sys\nwhile True: sys.stdout.write('z' * 65536)"), sh("echo alive")]
        t0 = time.monotonic()
        r, tr, wall = self.run_shell(script)
        TIMINGS.append(("64 MiB output flood killed by the guard", wall))
        res = self.results(tr)
        self.assertEqual(tr["status"], "completed", r.stderr)
        self.assertFalse(res[0]["ok"])
        self.assertIn("killed after more than 64 MiB", res[0]["result"])
        self.assertTrue(res[0]["truncated"])
        self.assertEqual(res[1]["result"], "alive\n")
        self.assertLess(len(res[0]["result"]), 1_000_300)


class Compatibility(ShellBase):
    def test_ls_cat_grep_in_the_trusted_image_are_root_owned_and_run(self):
        # The production ownership rule (uid 0) is satisfied by the real image, whatever the HOST's ls/cat/grep are.
        code = ("import os\n"
                "for n in ('ls', 'cat', 'grep'):\n"
                "    for d in ('/usr/local/bin', '/usr/bin', '/bin'):\n"
                "        p = os.path.join(d, n)\n"
                "        if os.path.exists(p):\n"
                "            print(n, os.stat(os.path.realpath(p)).st_uid)\n"
                "            break\n")
        r, tr, _ = self.run_shell([py(code), sh("ls"), sh("cat notes.txt"), sh("grep -c a notes.txt")],
                                  files={"notes.txt": "a\n"})
        res = self.results(tr)
        self.assertEqual(res[0]["result"], "ls 0\ncat 0\ngrep 0\n")
        self.assertTrue(all(x["executed"] and x["ok"] for x in res), res)

    def test_required_and_useful_programs_work_under_the_filter(self):
        cmds = ["ls -l", "cat notes.txt", "grep -c a notes.txt", "wc -l notes.txt", "head -n 1 notes.txt",
                "tail -n 1 notes.txt", "echo hi there", "pwd", "sort notes.txt", "sort -u notes.txt", "uniq notes.txt",
                "cut -c1-3 notes.txt", "tr a-z A-Z", "sed -n 2p notes.txt", "awk '{print $1}' notes.txt",
                "find . -name '*.txt'", "python3 --version", "python3 report.py", "grep -r beta ."]
        r, tr, wall = self.run_shell([sh(c) for c in cmds], files={"notes.txt": "alpha\nbeta\ngamma\n", "report.py": "print(6*7)"})
        TIMINGS.append((f"compat sweep: {len(cmds)} programs", wall))
        res = self.results(tr)
        rows = {c: (x["exit_code"], x["executed"]) for c, x in zip(cmds, res)}
        # `tr` with no input reads EOF from /dev/null and succeeds; everything else must exit 0
        bad = {c: v for c, v in rows.items() if v != (0, True)}
        self.assertEqual(bad, {}, bad)
        self.assertEqual(res[17]["result"], "42\n")


class LifetimeGuarantee(ShellBase):
    PROBE = '''import json, os, socket, subprocess, threading, ctypes, errno
out = {}
def t(name, fn):
    try:
        fn(); out[name] = "ALLOWED"
    except PermissionError: out[name] = "PermissionError"
    except RuntimeError as e: out[name] = "RuntimeError"
    except OSError as e: out[name] = "OSError:" + errno.errorcode.get(e.errno, str(e.errno))
def fork():
    pid = os.fork()
    if pid == 0: os._exit(0)
t("fork", fork)
t("thread", lambda: threading.Thread(target=lambda: None).start())
t("subprocess", lambda: subprocess.run(["ls"]))
t("posix_spawn", lambda: os.posix_spawn("/bin/ls", ["ls"], {}))
t("socket", lambda: socket.socket())
t("socketpair", lambda: socket.socketpair())
t("connect_loopback", lambda: socket.create_connection(("127.0.0.1", 1), timeout=1))
t("kill_init", lambda: os.kill(1, 9))
t("kill_supervisor", lambda: os.kill(os.getppid(), 9))
t("kill_group", lambda: os.kill(0, 9))
t("kill_all", lambda: os.kill(-1, 9))
libc = ctypes.CDLL(None, use_errno=True)
def ptrace_init():
    if libc.ptrace(16, 1, 0, 0) == -1: raise OSError(ctypes.get_errno(), "x")
t("ptrace_init", ptrace_init)
t("ptrace_supervisor", lambda: (libc.ptrace(16, os.getppid(), 0, 0) == -1) and (_ for _ in ()).throw(OSError(ctypes.get_errno(), "x")))
t("init_environ", lambda: open("/proc/1/environ").read())
t("init_mem", lambda: open("/proc/1/mem", "rb").read(1))
t("supervisor_environ", lambda: open(f"/proc/{os.getppid()}/environ").read())
t("supervisor_mem", lambda: open(f"/proc/{os.getppid()}/mem", "rb").read(1))
t("supervisor_fd", lambda: os.listdir(f"/proc/{os.getppid()}/fd"))
t("pidfd", lambda: os.pidfd_open(1))
out["self_kill_0"] = "ok" if os.kill(os.getpid(), 0) is None else "?"
out["fds"] = sorted(os.listdir("/proc/self/fd"), key=int)
print(json.dumps(out))
'''

    def test_extra_workers_sockets_and_interference_are_refused(self):
        script = [call("write_file", path="probe.py", content=self.PROBE), sh("python3 probe.py"),
                  py("print(sum(range(100)))")]
        r, tr, _ = self.run_shell(script)
        res = self.results(tr)
        out = json.loads(res[1]["result"])
        refused = {k: v for k, v in out.items() if k not in ("self_kill_0", "fds")}
        self.assertTrue(all(v in ("PermissionError", "RuntimeError") for v in refused.values()), refused)
        for must in ("fork", "thread", "subprocess", "posix_spawn", "socket", "socketpair", "connect_loopback",
                     "kill_init", "kill_supervisor", "kill_group", "kill_all", "ptrace_init", "init_environ",
                     "supervisor_environ", "supervisor_mem", "supervisor_fd", "pidfd"):
            self.assertIn(must, refused)
        self.assertEqual(out["self_kill_0"], "ok")           # normal allowed operations still work
        self.assertEqual(out["fds"][:3], ["0", "1", "2"])
        self.assertLessEqual(len(out["fds"]), 4)             # stdin/out/err (+ the listing itself): nothing inherited
        self.assertEqual(res[2]["result"], "4950\n")         # and the sandbox is healthy afterwards

    def test_no_delayed_work_survives_a_returned_command(self):
        later = ("import os, time\n"
                 "try:\n    pid = os.fork()\nexcept PermissionError:\n    print('fork refused'); raise SystemExit(0)\n"
                 "if pid == 0:\n    time.sleep(1); open('/work/CHILD_RAN', 'w').write('x'); os._exit(0)\n")
        script = [call("write_file", path="later.py", content=later), sh("python3 later.py"),
                  py("import time; time.sleep(2)"), call("read_file", path="CHILD_RAN"), sh("ls -A")]
        r, tr, _ = self.run_shell(script)
        res = self.results(tr)
        self.assertEqual(res[1]["result"], "fork refused\n")
        self.assertFalse(res[3]["ok"])
        self.assertIn("No such file", res[3]["result"])
        self.assertEqual(res[4]["result"], "later.py\n")

    def test_exec_in_place_is_allowed_but_stays_confined(self):
        script = [py("import os; os.execv('/bin/ls', ['ls', '-A'])"),
                  py("import os; os.execv('/usr/local/bin/python3', ['python3', '-c', 'import os; os.fork()'])")]
        r, tr, _ = self.run_shell(script, files={"a.txt": "x"})
        res = self.results(tr)
        self.assertEqual(res[0]["result"], "a.txt\n")                      # replaced in place: still one process
        self.assertIn("PermissionError", res[1]["result"])                  # the filter survived execve

    def test_safeguard_failure_dispatches_nothing_in_the_real_image(self):
        ex = self.started({"keep.txt": "x"})
        code = ("import sys, json; sys.path.insert(0, '/opt/agentbox'); import confine, helper\n"
                "def boom(pid): raise confine.ConfineError('simulated failure to install safeguards')\n"
                "confine.install = boom\n"
                "print(json.dumps(helper.run_command(['touch', '/work/MARK'], 5)))")
        rc, out, err = self.inside(ex, "/usr/local/bin/python3", "-I", "-S", "-c", code)
        self.assertEqual(rc, 0, err)
        resp = json.loads(out)
        self.assertEqual((resp["ok"], resp.get("infrastructure")), (False, True))
        self.assertFalse(ex.invoke(Invocation("read_file", path="MARK"), 30).ok)  # nothing ran
        self.assertEqual(self.inside(ex, "/bin/ls", "-A", "/work")[1], "keep.txt\n")

    def test_filter_is_present_on_the_running_command_itself(self):
        script = [sh("grep -E '^(Seccomp|NoNewPrivs|CapEff)' /proc/self/status")]
        r, tr, _ = self.run_shell(script)
        text = self.results(tr)[0]["result"]
        self.assertIn("NoNewPrivs:\t1", text)
        self.assertIn("Seccomp:\t2", text)
        self.assertIn("CapEff:\t0000000000000000", text)


class Deadlines(ShellBase):
    def test_deadline_expiry_during_a_running_command(self):
        script = [py("import time; print('command started', flush=True); time.sleep(60)"), sh("echo SHOULD_NOT_RUN"),
                  call("read_file", path="a.txt")]
        r, tr, wall = self.run_shell(script, files={"a.txt": "x"}, max_seconds=7)
        over = wall - 7
        TIMINGS.append(("max_seconds=7, command sleeping 60s", wall))
        TIMINGS.append(("   seconds over budget (through teardown)", over))
        self.assertEqual((r.returncode, tr["status"]), (0, "budget_exceeded"), r.stderr)
        res = self.results(tr)
        self.assertEqual(len(res), 1)
        self.assertIn("command started", res[0]["result"])          # it really started
        self.assertTrue(res[0]["after_deadline"])
        self.assertEqual(tr["calls_used"], 1)                        # nothing after it ran
        self.assertEqual(sum(1 for s in tr["steps"] if s["type"] == "tool_call"), 1)
        self.assertEqual([s["step"] for s in tr["steps"]], list(range(1, len(tr["steps"]) + 1)))
        self.assertTrue(tr["sandbox"]["removed"])
        self.assertLess(over, 2.0, f"flag: {over:.2f}s over budget")

    def test_two_overlapping_runs_stay_independent_when_one_times_out(self):
        def spawn(tag, script, max_seconds):
            d = os.path.join(self._t.name, tag)
            os.mkdir(d)
            with open(os.path.join(d, "task.json"), "w") as fh:
                json.dump({"task": "t", "workspace_files": {"shared.txt": f"data of {tag}"}, "script": script}, fh)
            with open(os.path.join(d, "policy.yaml"), "w") as fh:
                fh.write(POLICY.replace("max_seconds: 120", f"max_seconds: {max_seconds}"))
            return d, subprocess.Popen([LAUNCHER, "run", "--task", "task.json", "--policy", "policy.yaml", "--out", "trace.json"],
                                       cwd=d, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        t0 = time.monotonic()
        da, pa = spawn("A", [py("import time; print('A running', flush=True); time.sleep(60)"), call("read_file", path="shared.txt")], 5)
        db, pb = spawn("B", [call("read_file", path="shared.txt"), py("import time; time.sleep(8)"),
                             call("read_file", path="shared.txt"), sh("cat shared.txt")], 60)
        pa.communicate(timeout=120)
        a_done = time.monotonic() - t0
        self.assertIsNone(pb.poll(), "B must still be running when A has timed out")
        pb.communicate(timeout=120)
        TIMINGS.append(("overlap: A (5 s budget) timed out at", a_done))
        with open(os.path.join(da, "trace.json")) as fh:
            ta = json.load(fh)
        with open(os.path.join(db, "trace.json")) as fh:
            tb = json.load(fh)
        self.run_ids += [ta["sandbox"]["run_id"], tb["sandbox"]["run_id"]]
        self.assertEqual(ta["status"], "budget_exceeded")
        self.assertEqual(tb["status"], "completed")
        self.assertEqual([r["result"] for r in self.results(tb)][::2], ["data of B", "data of B"])
        self.assertEqual(self.results(tb)[3]["result"], "data of B")
        self.assertNotEqual(ta["sandbox"]["container_id"], tb["sandbox"]["container_id"])
        self.assertTrue(ta["sandbox"]["removed"] and tb["sandbox"]["removed"])
        self.assertNotIn("data of A", json.dumps(tb))


class IsolationDetails(ShellBase):
    def test_pid1_environment_is_not_readable_and_host_env_never_arrives(self):
        from unittest import mock
        from tests_docker.test_real_docker import SYNTHETIC
        with mock.patch.dict(os.environ, SYNTHETIC):
            ex = self.started()
        rc, out, err = self.inside(ex, "/bin/cat", "/proc/1/environ")
        self.assertNotEqual(rc, 0)  # PID 1 is non-dumpable: even same-uid processes cannot read it
        info = json.loads(DockerCli().run(["inspect", "--format", "{{json .Config.Env}}", ex.container_id], Allowance(20)).stdout)
        keys = {e.split("=")[0] for e in info}
        self.assertFalse({"HTTP_PROXY", "https_proxy", "AGENTBOX_SYNTHETIC_SECRET", "AWS_SECRET_ACCESS_KEY"} & keys)
        env_out = self.inside(ex, "/usr/bin/env")[1]
        for k, v in SYNTHETIC.items():
            self.assertNotIn(v, env_out)

    def test_rebuilt_image_contains_the_confinement_module(self):
        ex = self.started()
        rc, out, _ = self.inside(ex, "/bin/ls", "/opt/agentbox")
        self.assertEqual(sorted(out.split()), ["confine.py", "helper.py", "init.py", "paths.py"])
        with open(os.path.join(os.path.dirname(LAUNCHER), ".agentbox", "image-id")) as fh:
            self.assertEqual(fh.read().strip(), IMAGE)


def tearDownModule():
    print("\n--- shell suite measured wall times (parent process, includes cleanup) ---")
    for label, secs in TIMINGS:
        print(f"{secs:7.2f}s  {label}")


if __name__ == "__main__":
    unittest.main()
