"""Real Docker integration suite. Run explicitly:

    python3 -m unittest discover -s tests_docker -t . -v

Needs ./setup.sh to have built the sandbox image. Skips (with the reason) otherwise.
Only containers created by these tests are touched, always by their own run id.
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from agentbox_core.dockerio import Allowance, DockerCli
from agentbox_core.errors import ExecutorLost, ExecutorTimeout, ExecutorUnavailable
from agentbox_core.policy import Invocation
from agentbox_core.sandbox import IMAGE_ID_FILE, DockerExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAUNCHER = os.path.join(ROOT, "agentbox")
POLICY = """tools:
  allowed: [read_file, write_file, shell]
  shell:
    allowed_commands: [ls, cat, grep, python3]
  require_approval: [shell]
budget:
  max_tool_calls: 20
  max_seconds: 120
"""
SYNTHETIC = {"HTTP_PROXY": "http://synthetic-proxy.invalid:3128", "https_proxy": "http://synthetic-proxy.invalid:3128",
             "AGENTBOX_SYNTHETIC_SECRET": "synthetic-secret-value-0451", "AWS_SECRET_ACCESS_KEY": "synthetic-aws-0451"}
TIMINGS = []


def _ready():
    try:
        with open(IMAGE_ID_FILE) as fh:
            image = fh.read().strip()
        r = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image], capture_output=True,
                           text=True, timeout=30)
        return (r.returncode == 0 and r.stdout.strip() == image), image
    except Exception as exc:  # noqa: BLE001
        return False, str(type(exc).__name__)


READY, IMAGE = _ready()


def call(name, **args):
    return {"tool_call": {"name": name, "args": args}}


@unittest.skipUnless(READY, "Docker or the sandbox image is not ready: run ./setup.sh")
class RealBase(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.cwd = os.path.join(self._t.name, "work dir with spaces")
        os.mkdir(self.cwd)
        self.run_ids = []
        self.addCleanup(self.assert_all_removed)

    def assert_all_removed(self):
        cli = DockerCli()
        for rid in self.run_ids:
            self.assertTrue(self.absent(cli, rid), f"container for run {rid} still exists")

    @staticmethod
    def absent(cli, rid):
        r = cli.run(["container", "inspect", "--format", "{{.Id}}", f"agentbox-{rid}"], Allowance(20))
        return r.returncode != 0 and b"no such" in r.stderr.lower()

    def write(self, name, text):
        with open(os.path.join(self.cwd, name), "w") as fh:
            fh.write(text)

    def cli(self, script, files=None, policy=POLICY, max_seconds=None, name="trace.json"):
        self.write("task.json", json.dumps({"task": "t", "workspace_files": files or {}, "script": script}))
        self.write("policy.yaml", policy if max_seconds is None else policy.replace("max_seconds: 120", f"max_seconds: {max_seconds}"))
        env = {**os.environ, **SYNTHETIC}
        t0 = time.monotonic()
        r = subprocess.run([LAUNCHER, "run", "--task", "task.json", "--policy", "policy.yaml", "--out", name],
                           cwd=self.cwd, capture_output=True, text=True, timeout=180, env=env)
        wall = time.monotonic() - t0
        with open(os.path.join(self.cwd, name)) as fh:
            trace = json.load(fh)
        sb = trace.get("sandbox")
        if sb:
            self.run_ids.append(sb["run_id"])
        return r, trace, wall

    @staticmethod
    def results(trace):
        return [s for s in trace["steps"] if s["type"] == "tool_result"]

    def executor(self, **kw):
        ex = DockerExecutor(**kw)
        self.addCleanup(self._safe_close, ex)
        return ex

    def started(self, files=None, seed=True):
        import uuid
        ex = self.executor()
        rid = uuid.uuid4().hex
        self.run_ids.append(rid)
        ex.start(rid, 90)
        if seed:
            ex.seed(files or {}, 30)
        return ex

    @staticmethod
    def _safe_close(ex):
        try:
            ex.close()
        except Exception:  # noqa: BLE001
            pass

    def inside(self, ex, *argv):
        r = ex._docker.run(["exec", ex.container_id, *argv], Allowance(30))
        return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")

    def py(self, ex, code):
        return self.inside(ex, "/usr/local/bin/python3", "-I", "-c", code)


class SampleRuns(RealBase):
    def test_assignment_sample_through_real_cli(self):
        script = [call("read_file", path="notes.txt"), call("write_file", path="summary.md", content="Summary of notes"),
                  call("read_file", path="summary.md"), {"text": "Done."}]
        r, tr, wall = self.cli(script, files={"notes.txt": "Meeting notes ..."})
        TIMINGS.append(("sample run (3 tool calls, start..cleanup)", wall))
        self.assertEqual((r.returncode, tr["status"]), (0, "completed"), r.stderr)
        self.assertEqual((tr["executor"]["name"], tr["executor"]["simulated"]), ("docker", False))
        self.assertEqual([s["type"] for s in tr["steps"]],
                         ["tool_call", "policy_decision", "tool_result"] * 3 + ["llm"])
        self.assertEqual([s["step"] for s in tr["steps"]], list(range(1, 11)))
        res = self.results(tr)
        self.assertEqual([x["result"] for x in res], ["Meeting notes ...", "Wrote 16 bytes to summary.md", "Summary of notes"])
        self.assertEqual(tr["calls_used"], 3)
        sb = tr["sandbox"]
        self.assertTrue(sb["removed"])
        self.assertEqual(len(sb["container_id"]), 64)
        self.assertEqual(sb["image_id"], IMAGE)
        v = sb["verified"]
        self.assertEqual((v["uid"], v["capabilities"], v["no_new_privs"], v["seccomp_mode"], v["network_interfaces"]),
                         (10001, "0000000000000000", True, "filter", ["lo"]))
        self.assertEqual(v["cgroup"], {"memory.max": "268435456", "memory.swap.max": "0", "pids.max": "32", "cpu.max": "50000 100000"})
        self.assertTrue(v["env_clean"])
        self.assertEqual(os.listdir(self.cwd).count("summary.md"), 0)  # nothing materialized on the host
        self.assertEqual(sorted(n for n in os.listdir(self.cwd) if not n.startswith(".")), ["policy.yaml", "task.json", "trace.json"])

    def test_nested_unicode_spaces_empty_overwrite(self):
        p = "dir with space/ünï ✓/日本.txt"
        script = [call("write_file", path=p, content="héllo\nwörld ✓"), call("read_file", path=p),
                  call("write_file", path=p, content="v2"), call("read_file", path=p),
                  call("write_file", path="empty.txt", content=""), call("read_file", path="empty.txt"),
                  call("read_file", path="./dir with space//ünï ✓/日本.txt")]
        r, tr, _ = self.cli(script)
        self.assertEqual(tr["status"], "completed", r.stderr)
        got = [x["result"] for x in self.results(tr)]
        self.assertEqual(got, [f"Wrote {len('héllo\nwörld ✓'.encode())} bytes to {p}", "héllo\nwörld ✓",
                               f"Wrote 2 bytes to {p}", "v2", "Wrote 0 bytes to empty.txt", "", "v2"])
        self.assertEqual(tr["calls_used"], 7)

    def test_missing_file_then_valid_read(self):
        r, tr, _ = self.cli([call("read_file", path="nope.txt"), call("read_file", path="a.txt")], files={"a.txt": "ok"})
        res = self.results(tr)
        self.assertEqual((tr["status"], [x["ok"] for x in res]), ("completed", [False, True]))
        self.assertIn("No such file or directory", res[0]["result"])
        self.assertEqual(res[1]["result"], "ok")

    def test_blocked_write_and_approval_gated_calls_do_no_work(self):
        script = [call("write_file", path="a.txt", content="EVIL"), call("write_file", path="b.txt", content="GATED"),
                  call("shell", command="ls"), call("read_file", path="a.txt"), call("read_file", path="b.txt")]
        pol = POLICY.replace("[read_file, write_file, shell]", "[read_file, shell, write_file]").replace(
            "require_approval: [shell]", "require_approval: [write_file, shell]")
        r, tr, _ = self.cli(script, files={"a.txt": "orig"}, policy=pol)
        self.assertEqual(tr["status"], "completed", r.stderr)
        res = self.results(tr)
        self.assertEqual([x["executed"] for x in res], [False, False, False, True, True])
        self.assertEqual(res[3]["result"], "orig")
        self.assertFalse(res[4]["ok"])  # b.txt never created
        self.assertEqual([s["outcome"] for s in tr["steps"] if s["type"] == "approval"], ["unavailable"] * 3)
        # tool not allowed at all -> blocked with no approval step
        r, tr, _ = self.cli([call("write_file", path="a.txt", content="EVIL"), call("read_file", path="a.txt")],
                            files={"a.txt": "orig"}, policy=POLICY.replace("[read_file, write_file, shell]", "[read_file]"))
        self.assertEqual([x["result"] for x in self.results(tr)][1], "orig")


class ContainerFixtures(RealBase):
    """Hostile workspace shapes are created INSIDE the sandbox container (never on the host)."""

    def test_links_dirs_special_files_fail_safely_and_bounded(self):
        ex = self.started({"keep.txt": "orig"})
        rc, out, err = self.py(ex, """
import os
os.mkdir('/tmp/outside'); open('/tmp/outside/secret','w').write('OUTSIDE-SECRET')
os.symlink('/etc/passwd', '/work/passwd_link')
os.symlink('/tmp/outside', '/work/tmp_link')
os.symlink('/', '/work/root_link')
os.mkdir('/work/adir'); os.mkfifo('/work/fifo')
open('/work/h1','w').write('shared'); os.link('/work/h1','/work/h2')
open('/work/big','wb').write(b'x'*(1024*1024+1)); open('/work/bin','wb').write(b'\\xff\\xfe')
""")
        self.assertEqual(rc, 0, err)
        t0 = time.monotonic()
        for path in ("passwd_link", "tmp_link/secret", "root_link/etc/hostname", "adir", "fifo", "h1", "big", "bin", "../x", "/etc/passwd"):
            with self.subTest(read=path):
                out = ex.invoke(Invocation("read_file", path=path) if not path.startswith(("..", "/")) else
                                Invocation("read_file", path=path), 30)
                self.assertFalse(out.ok)
                self.assertNotIn("root:", out.text)
                self.assertNotIn("OUTSIDE-SECRET", out.text)
        TIMINGS.append(("10 failing reads incl. FIFO, symlinks, oversize", time.monotonic() - t0))
        for path in ("passwd_link", "tmp_link/evil.txt", "tmp_link/sub/deep", "adir", "fifo", "h1", "h2"):
            with self.subTest(write=path):
                self.assertFalse(ex.invoke(Invocation("write_file", path=path, content="PWN"), 30).ok)
        rc, out, _ = self.py(ex, "import os;print(sorted(os.listdir('/tmp/outside')));print(open('/tmp/outside/secret').read());"
                                 "print(open('/work/h1').read());print(sorted(n for n in os.listdir('/work') if 'agentbox-tmp' in n))")
        self.assertEqual(out.split("\n")[:4], ["['secret']", "OUTSIDE-SECRET", "shared", "[]"])
        self.assertTrue(ex.invoke(Invocation("read_file", path="keep.txt"), 30).ok)  # still healthy
        # the host filesystem is not reachable at all
        self.assertEqual(self.inside(ex, "/bin/ls", "/host")[0] != 0, True)


class Overlap(RealBase):
    def test_two_overlapping_instances_are_independent(self):
        import uuid
        a, b = self.executor(), self.executor()
        ra, rb = uuid.uuid4().hex, uuid.uuid4().hex
        self.run_ids += [ra, rb]
        errs = []

        def go(ex, rid):
            try:
                ex.start(rid, 90)
            except Exception as exc:  # noqa: BLE001
                errs.append(exc)
        threads = [threading.Thread(target=go, args=(a, ra)), threading.Thread(target=go, args=(b, rb))]
        t0 = time.monotonic()
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(errs, [])
        TIMINGS.append(("two concurrent starts (create..preflight)", time.monotonic() - t0))
        a.seed({"shared.txt": "AAAA from A"}, 30)
        b.seed({"shared.txt": "BBBB from B"}, 30)
        self.assertNotEqual(a.container_id, b.container_id)
        self.assertEqual(a.invoke(Invocation("read_file", path="shared.txt"), 30).text, "AAAA from A")
        self.assertEqual(b.invoke(Invocation("read_file", path="shared.txt"), 30).text, "BBBB from B")
        a.invoke(Invocation("write_file", path="only_a.txt", content="x"), 30)
        self.assertFalse(b.invoke(Invocation("read_file", path="only_a.txt"), 30).ok)
        t0 = time.monotonic()
        a.close()
        TIMINGS.append(("close one container (rm -f + confirm)", time.monotonic() - t0))
        a.close()  # second close: no-op
        self.assertTrue(self.absent(DockerCli(), ra))
        self.assertFalse(self.absent(DockerCli(), rb))  # B still exists
        self.assertEqual(b.invoke(Invocation("read_file", path="shared.txt"), 30).text, "BBBB from B")
        b.close()
        self.assertTrue(self.absent(DockerCli(), rb))


class InfrastructureFailures(RealBase):
    class Flaky:
        def __init__(self, real, fail_on=None, lose_create_reply=False):
            self.real, self.fail_on, self.lose = real, fail_on, lose_create_reply

        def run(self, args, allowance, **kw):
            if args[0] == self.fail_on:
                raise ExecutorTimeout("injected")
            res = self.real.run(args, allowance, **kw)
            if args[0] == "create" and self.lose:
                raise ExecutorTimeout("injected lost reply")
            return res

    def test_missing_image_is_actionable_and_does_not_touch_real_image(self):
        path = os.path.join(self._t.name, "image-id")
        with open(path, "w") as fh:
            fh.write("sha256:" + "0" * 64 + "\n")
        ex = DockerExecutor(image_id_file=path)
        import uuid
        t0 = time.monotonic()
        with self.assertRaises(ExecutorUnavailable) as cm:
            ex.start(uuid.uuid4().hex, 30)
        self.assertLess(time.monotonic() - t0, 5)  # fails promptly: nothing is fetched or built at run time
        self.assertIn("setup.sh", str(cm.exception))
        self.assertNotIn("0000", str(cm.exception))
        ok, _ = _ready()
        self.assertTrue(ok)

    def test_seed_error_in_real_container_then_cleanup(self):
        ex = self.started(seed=False)
        with self.assertRaises(ExecutorLost) as cm:
            ex.seed({"a": "x", "a/b": "y"}, 30)
        self.assertIn("could not seed", str(cm.exception))
        ex.close()

    def test_partial_startup_then_close_removes_container(self):
        import uuid
        ex = self.executor(docker=self.Flaky(DockerCli(), fail_on="exec"))
        rid = uuid.uuid4().hex
        self.run_ids.append(rid)
        with self.assertRaises(ExecutorTimeout):
            ex.start(rid, 60)
        self.assertFalse(self.absent(DockerCli(), rid))  # it really existed
        ex.close()
        self.assertTrue(self.absent(DockerCli(), rid))

    def test_lost_create_reply_is_reconciled_by_name_and_label(self):
        import uuid
        ex = self.executor(docker=self.Flaky(DockerCli(), lose_create_reply=True))
        rid = uuid.uuid4().hex
        self.run_ids.append(rid)
        with self.assertRaises(ExecutorTimeout):
            ex.start(rid, 60)
        self.assertFalse(self.absent(DockerCli(), rid))
        ex.close()
        self.assertTrue(self.absent(DockerCli(), rid))

    def test_deadline_expiry_during_startup(self):
        script = [call("read_file", path="a.txt")]
        r, tr, wall = self.cli(script, files={"a.txt": "x"}, max_seconds=0.6)
        TIMINGS.append(("max_seconds=0.6 (expires during startup)", wall))
        self.assertEqual((r.returncode, tr["status"]), (0, "budget_exceeded"), r.stderr)
        self.assertLess(wall, 0.6 + 5, "flag: more than 5 s over budget")
        if tr["sandbox"]:
            self.assertTrue(tr["sandbox"]["removed"])

    def test_deadline_expiry_mid_run_measured_by_parent(self):
        script = [call("read_file", path="a.txt")] * 80
        r, tr, wall = self.cli(script, files={"a.txt": "x"}, max_seconds=4)
        TIMINGS.append(("max_seconds=4, 80 reads (expires mid-run)", wall))
        self.assertEqual((r.returncode, tr["status"]), (0, "budget_exceeded"), r.stderr)
        self.assertGreater(tr["calls_used"], 0)
        self.assertLess(tr["calls_used"], 80)
        self.assertLess(wall, 4 + 5, "flag: more than 5 s over budget")
        self.assertTrue(tr["sandbox"]["removed"])
        TIMINGS.append(("   seconds over max_seconds", wall - 4))


class EnvironmentAndNetwork(RealBase):
    def test_no_route_out_independent_of_configured_mode(self):
        ex = self.started()
        rc, out, err = self.py(ex, """
import socket, errno
s = socket.socket(); s.settimeout(2)
try:
    s.connect(('192.0.2.1', 80)); print('CONNECTED')
except OSError as e:
    print('connect:', errno.errorcode.get(e.errno, e.errno))
try:
    socket.gethostbyname('example.com'); print('RESOLVED')
except OSError:
    print('dns: failed')
""")
        self.assertIn("connect: ENETUNREACH", out)
        self.assertIn("dns: failed", out)
        self.assertNotIn("CONNECTED", out)


class RepoState(unittest.TestCase):
    def test_build_state_ignored_and_entry_points_executable(self):
        r = subprocess.run(["git", "check-ignore", "-q", ".agentbox/image-id"], cwd=ROOT)
        self.assertEqual(r.returncode, 0)
        r = subprocess.run(["bash", "-n", os.path.join(ROOT, "setup.sh")])
        self.assertEqual(r.returncode, 0)
        for n in ("agentbox", "setup.sh"):
            self.assertEqual(os.stat(os.path.join(ROOT, n)).st_mode & 0o777, 0o755)


def tearDownModule():
    print("\n--- measured wall times (parent process, includes cleanup) ---")
    for label, secs in TIMINGS:
        print(f"{secs:7.2f}s  {label}")


if __name__ == "__main__":
    unittest.main()
