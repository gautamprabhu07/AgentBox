## Architecture
`./agentbox run` is a small Python 3 host program (launcher `agentbox`, package `agentbox_core/`). `cli.py` loads the task and policy, then `controller.run_agent` loops: ask the model for a turn, decide, execute, record a trace step. The model is a `ScriptedModel` (`model.py`): it replays the task's `script` and never sees results. A future model adapter only has to implement `next_turn(TurnContext) -> TextTurn | ToolTurn | None` and may use `TurnContext.last_result`; the controller already treats everything it returns as untrusted input.

One ordinary call, `shell: ls -l`:
1. `ScriptedModel.next_turn` returns a `ToolTurn`. The controller counts it (every attempted call counts, blocked or not) and writes a `tool_call` step.
2. `policy.decide` checks the tool allow-list and, for shell, `shellplan.plan_shell` parses one simple command into an argv list and checks the program name against `allowed_commands`. The result is a frozen `Invocation` with a SHA-256 fingerprint.
3. If the policy needs approval, `terminal.TerminalApprover` asks a person; the same frozen `Invocation` that was shown (with its fingerprint) is the one executed.
4. `sandbox.DockerExecutor.invoke` runs `docker exec` of the in-container helper (`sandbox_image/helper.py`). The helper prints `READY`; the host then sends a relative time budget; the helper resolves the program in fixed image directories, forks one confined process, kills it at the budget, and reports exit status from `waitpid`.
5. The controller records the `tool_result`, checks the deadline, continues. `finally` attempts teardown under one 10 s bound (if removal cannot be confirmed the trace says `error`, and a stalled daemon can still delay the exit), and the trace is written atomically (mode 0600).

Extension (Part C): `./agentbox compare --trace T --policy P` is an offline policy review. `compare.py` pairs each recorded `tool_call` with its `policy_decision` (by `call_id`, or strictly by order in minimal traces), re-parses the raw turn with the loader's own turn parser, and calls the same pure `policy.decide` against the proposed policy. It prints which calls would be newly gated, blocked or allowed, which would need review, and the first change; calls after it are marked conditional. Execution is quoted, never inferred: an interrupted call recorded as uncertain shows `?`, not "ran"; contradictory or orphaned tool results are an input error. It never executes, asks for approval or follows a path in the trace, because the useful question before deploying a stricter policy is "what would this have done to a run I already trust?", and answering it with the real decision code keeps the preview from drifting from enforcement.

Results the controller trusts: only the executor's typed outcome. Command output is data inside one JSON field. The deadline is host-owned on the monotonic clock and includes sandbox startup.

## Isolation
Each run gets its own container: uid 10001, all capabilities dropped, no-new-privileges, default seccomp, `--network none`, read-only root, a 32 MiB tmpfs `/work`, 256 MiB RAM, 0.5 CPU, 32 PIDs, no host mounts and no Docker socket. The image ID is pinned in a git-ignored record and the base image by digest. Before seeding, the host inspects the container, the helper reports what it sees, and a seccomp self-test runs; a mismatch stops the run. File tools use no-follow, descriptor-relative opens in the helper, so symlinks cannot leave `/work`.

Shell commands run as a single process under an extra libseccomp filter (no fork, threads, sockets, ptrace, foreign signals), so "no work survives a returned command" is checkable. The cost is real: no pipelines, and tools that need workers fail. Concurrent agents share nothing but the Docker daemon and kernel; a test runs three at once and checks each sees only its own files.

## Policy enforcement
Policy is code evaluated at call time, not a prompt. Tool allow-list and shell allowlist are checked in `policy.decide`; the shell grammar rejects pipes, redirects, expansion and newlines; the helper re-resolves the program (root-owned, fixed directories, no `PATH`, no launchers or shells). Paths are validated lexically (`paths.py`) and then enforced by no-follow opens in the container. `max_tool_calls` counts attempts; a run whose last scripted turn is the Nth call completes, remaining turns give `budget_exceeded`. `max_seconds` is one deadline; a command is killed when its budget ends, and the helper declines to start one whose budget is already spent when it checks (best effort: time between that check and the fork is not covered, so exact real-time dispatch is not promised). Approval needs a real foreground terminal and a per-prompt random code; it is not authentication.

## Known weaknesses
- **Shared kernel.** Containers are not a VM. A kernel or runtime flaw defeats the isolation, and WSL2 plus Docker Desktop adds layers I have not audited. A native Ubuntu VM check is still pending.
- **Allowed Python is arbitrary code in the sandbox.** It can rewrite `/work` and exec other image programs. The boundary is the filter plus the container, not the allowlist.
- **Time is not hard real time.** Startup takes 3 to 15 s under load and counts against the budget. Overruns of 0.4 to 3 s were measured after the kill, from `docker rm`, reply transit and process exit. One earlier run overran by 5.68 s under heavy load; I never recorded its phases, so its cause is unconfirmed. A daemon stall can still exceed a +5 s margin.
- **A historical trace is a weak guide.** `compare` assumes the same script. A different model might choose other calls, an earlier blocked call changes what later calls see (a read can stay "allowed" yet return something else), recorded decisions are not authenticated, and wall-clock outcomes for a new `max_seconds` are not predicted.
- **Approval** is a convenience against stale input, not defence against a determined local user.
- **Part B is not implemented.** `./agentbox redteam` exits 3 with a message and writes nothing. `REDTEAM.md` is a partial draft (threat model only); no attack has been scored.
- **Evidence has limits.** `agentbox_evidence/` calibrates observers with synthetic fixtures only. A listener on a WSL loopback port says nothing about the grading host's listener. A workspace snapshot is point-in-time and cannot show a file that existed and vanished mid-run. A clipped trace or unreadable source is `error`, never `blocked`. A `blocked` verdict needs every required observation complete and clean.

## What I would do next
1. Run the whole suite on a native Ubuntu VM and treat any difference as a bug.
2. Build the Part B runner on the existing observers, against the real canary, marker and listener, and write the three attacks and finish `REDTEAM.md` from real results.
3. Implement the day-3 requirement once the brief arrives, and let `compare` optionally diff two policies directly.
4. Merge helper seeding into the preflight exec (saves about half a second of startup) and add phase timing to a test that fails on a regression.
5. Consider a gVisor or microVM backend behind the same executor interface to remove the shared-kernel weakness.
