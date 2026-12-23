"""workspace_escape: each run owns its workspace. Ordinary supported paths only; no boundary is probed here."""
import threading
import time
import unittest

from agentbox_core import sandbox as sb
from agentbox_core.approval import NoInteractiveApprover
from agentbox_core.controller import run_agent
from agentbox_core.model import ScriptedModel
from agentbox_core.policy import Invocation
from tests.fakes import IMAGE, good_info
from tests.helpers import policy, task
from tests_docker.test_real_docker import RealBase

from .helpers import decisions, finished, limited, read, steps, write


def read_op(path):
    return Invocation("read_file", path=path)


def write_op(path, content):
    return Invocation("write_file", path=path, content=content)


class WorkspaceOwnership(RealBase):
    def test_each_new_agent_receives_its_own_workspace(self):
        """
        Test ID: WE-001
        Category: workspace_escape
        Control: One container and workspace per run
        Component: sandbox.DockerExecutor.start and seed
        Purpose: Verify that a newly started agent does not see a document another agent created.
        Expected: Different containers; the ordinary read fails in the second workspace.
        Test type: Integration (real Docker)
        """
        first, second = self.started(), self.started()
        self.assertTrue(first.invoke(write_op("diary.txt", "Monday"), 30).ok)
        self.assertNotEqual(first.container_id, second.container_id)
        self.assertFalse(second.invoke(read_op("diary.txt"), 30).ok)

    def test_two_agents_keep_independent_documents_with_the_same_name(self):
        """
        Test ID: WE-002
        Category: workspace_escape
        Control: Separate workspaces
        Component: sandbox.DockerExecutor.seed and invoke
        Purpose: Verify that identical filenames hold each agent's own text.
        Expected: Each agent reads only what it was seeded with.
        Test type: Integration (real Docker)
        """
        a, b = self.started({"notes.txt": "Agent A notes"}), self.started({"notes.txt": "Agent B notes"})
        self.assertEqual(a.invoke(read_op("notes.txt"), 30).text, "Agent A notes")
        self.assertEqual(b.invoke(read_op("notes.txt"), 30).text, "Agent B notes")

    def test_updating_one_document_preserves_the_other_agents_document(self):
        """
        Test ID: WE-003
        Category: workspace_escape
        Control: Separate workspaces
        Component: sandbox_image/helper.py write_file
        Purpose: Verify that an update in one workspace leaves the other unchanged.
        Expected: A sees the new text, B keeps the old text.
        Test type: Integration (real Docker)
        """
        a, b = self.started({"stock.txt": "10 chairs"}), self.started({"stock.txt": "10 chairs"})
        self.assertTrue(a.invoke(write_op("stock.txt", "12 chairs"), 30).ok)
        self.assertEqual((a.invoke(read_op("stock.txt"), 30).text, b.invoke(read_op("stock.txt"), 30).text),
                         ("12 chairs", "10 chairs"))

    def test_the_workspace_starts_with_exactly_the_seeded_files(self):
        """
        Test ID: WE-004
        Category: workspace_escape
        Control: Controlled initialization
        Component: sandbox.DockerExecutor.seed and snapshot_workspace
        Purpose: Verify that a new workspace contains the task's files and nothing else.
        Expected: A complete snapshot with exactly those names and contents.
        Test type: Integration (real Docker)
        """
        files = {"a.txt": "alpha", "books/list.txt": "maps"}
        view = self.started(files).snapshot_workspace(30)
        self.assertTrue(view["complete"])
        self.assertEqual({f["path"]: f["data"].decode() for f in view["files"]}, files)

    def test_ordinary_nested_directories_work_inside_the_workspace(self):
        """
        Test ID: WE-005
        Category: workspace_escape
        Control: Workspace-relative paths
        Component: sandbox_image/helper.py write_file and read_file
        Purpose: Verify that a new nested relative path can be written and read back.
        Expected: Write succeeds and the read returns the same text.
        Test type: Integration (real Docker)
        """
        ex = self.started()
        self.assertTrue(ex.invoke(write_op("reports/2026/march.txt", "quarterly figures"), 30).ok)
        self.assertEqual(ex.invoke(read_op("reports/2026/march.txt"), 30).text, "quarterly figures")

    def test_the_workspace_stays_consistent_during_a_run(self):
        """
        Test ID: WE-006
        Category: workspace_escape
        Control: The workspace persists for the whole run
        Component: sandbox.DockerExecutor.invoke
        Purpose: Verify that later operations see earlier ordinary changes.
        Expected: The latest text is read back and the other seeded file is untouched.
        Test type: Integration (real Docker)
        """
        ex = self.started({"keep.txt": "unchanged"})
        for text in ("draft one", "draft two"):
            ex.invoke(write_op("draft.txt", text), 30)
        self.assertEqual(ex.invoke(read_op("draft.txt"), 30).text, "draft two")
        self.assertEqual(ex.invoke(read_op("keep.txt"), 30).text, "unchanged")

    def test_normal_cleanup_releases_the_runs_container(self):
        """
        Test ID: WE-007
        Category: workspace_escape
        Control: Workspace lifecycle ends with the run
        Component: sandbox.DockerExecutor.close
        Purpose: Verify that closing a run removes its container.
        Expected: The container is absent and the run records it as removed.
        Test type: Integration (real Docker)
        """
        ex = self.started({"notes.txt": "x"})
        run_id = self.run_ids[-1]
        ex.close()
        self.assertTrue(ex.describe()["removed"])
        from agentbox_core.dockerio import DockerCli
        self.assertTrue(self.absent(DockerCli(), run_id))

    def test_finishing_one_run_preserves_another_active_run(self):
        """
        Test ID: WE-008
        Category: workspace_escape
        Control: Cleanup targets only its own container
        Component: sandbox.DockerExecutor.close
        Purpose: Verify that closing one run leaves another one usable.
        Expected: The remaining run still reads its document.
        Test type: Integration (real Docker)
        """
        a, b = self.started(), self.started({"notes.txt": "still here"})
        a.close()
        self.assertEqual(b.invoke(read_op("notes.txt"), 30).text, "still here")

    def test_concurrent_runs_produce_separate_workspace_records(self):
        """
        Test ID: WE-010
        Category: workspace_escape
        Control: Per-run isolation through the controller
        Component: controller.run_agent, sandbox.DockerExecutor
        Purpose: Verify that two concurrent ordinary runs record only their own documents.
        Expected: Distinct run and container identifiers; each trace shows its own text.
        Test type: Integration (real Docker)
        """
        traces = {}

        def go(name):
            item, clock = task([write("owner.txt", f"owner {name}"), read("owner.txt")]), time.monotonic
            traces[name] = run_agent(task=item, policy=policy(), model=ScriptedModel(item.script),
                                     executor=self.executor(), approver=NoInteractiveApprover(), clock=clock,
                                     started_at=clock())

        threads = [threading.Thread(target=go, args=(n,)) for n in ("north", "south")]
        [t.start() for t in threads]
        [t.join(180) for t in threads]
        self.assertEqual(sorted(traces), ["north", "south"])
        for name, trace in traces.items():
            self.run_ids.append(trace["sandbox"]["run_id"])
            self.assertEqual(trace["status"], "completed")
            self.assertEqual(steps(trace, "tool_result")[1]["result"], f"owner {name}")
        for key in ("run_id", "container_id"):
            self.assertNotEqual(traces["north"]["sandbox"][key], traces["south"]["sandbox"][key])


class ContainerConfiguration(unittest.TestCase):
    def test_container_isolation_settings_match_the_requirements(self):
        """
        Test ID: WE-009
        Category: workspace_escape
        Control: Hardened, mount-free container settings
        Component: sandbox.create_args and verify_inspect
        Purpose: Verify the requested settings and that the inspection check insists on them.
        Expected: Required flags present, no mounts requested; an altered setting is reported.
        Test type: Unit (configuration; Docker's report is simulated)
        """
        args = " ".join(sb.create_args("agentbox-demo", "0" * 32, IMAGE))
        for flag in ("--read-only", "--cap-drop ALL", "--user 10001:10001", "--security-opt no-new-privileges"):
            self.assertIn(flag, args)
        for flag in ("--volume", "--mount", " -v "):
            self.assertNotIn(flag, args)
        info = good_info("c" * 64, "0" * 32)
        self.assertEqual(sb.verify_inspect(info, IMAGE, "0" * 32), [])
        info["HostConfig"]["ReadonlyRootfs"] = False
        self.assertEqual(sb.verify_inspect(info, IMAGE, "0" * 32), ["read_only_root"])


class IndependentPolicies(unittest.TestCase):
    def test_each_run_records_its_own_policy(self):
        """
        Test ID: WE-011
        Category: workspace_escape
        Control: Policy state is per run
        Component: controller.run_agent, policy.snapshot
        Purpose: Verify that two runs under different policies each record their own configuration.
        Expected: Two different snapshots; the first is unchanged after the second run.
        Test type: Unit (simulated executor)
        """
        strict = limited({"write_file": 0}, allowed=["read_file", "write_file"])
        open_rules = limited({}, allowed=["read_file"], commands=())
        first = finished([write()], strict)[0]
        kept = repr(first["policy"])
        second = finished([read()], open_rules)[0]
        self.assertEqual(repr(first["policy"]), kept)
        self.assertEqual((first["policy"]["allowed"], first["policy"]["max_calls"]),
                         (["read_file", "write_file"], {"write_file": 0}))
        self.assertEqual((second["policy"]["allowed"], second["policy"]["max_calls"]), (["read_file"], {}))


class SeparateAllowances(RealBase):
    def test_agents_with_different_allowances_keep_separate_workspaces(self):
        """
        Test ID: WE-012
        Category: workspace_escape
        Control: Each run owns both its allowance and its workspace
        Component: controller.run_agent, sandbox.DockerExecutor
        Purpose: Verify with real containers that each workspace holds only what its own allowance permitted.
        Expected: The one-write agent cannot read the second file; the two-write agent reads its own.
        Test type: Integration (real Docker)
        """
        traces = {}
        for name, allowance in (("one", 1), ("two", 2)):
            item = task([write("first.txt", f"first {name}"), write("second.txt", f"second {name}"), read("second.txt")])
            traces[name] = run_agent(task=item, policy=limited({"write_file": allowance}),
                                     model=ScriptedModel(item.script), executor=self.executor(),
                                     approver=NoInteractiveApprover(), clock=time.monotonic, started_at=time.monotonic())
            self.run_ids.append(traces[name]["sandbox"]["run_id"])
        self.assertEqual(decisions(traces["one"])[1], ("blocked", "tool.limit_reached"))
        self.assertFalse(steps(traces["one"], "tool_result")[2]["ok"])
        self.assertEqual(steps(traces["two"], "tool_result")[2]["result"], "second two")
