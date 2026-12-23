# REDTEAM.md (PARTIAL DRAFT)

**Status: the Part B evaluation has not been run.** No attack has been designed, executed or scored. `redteam/` and
`redteam_results.json` do not exist, and `./agentbox redteam` is an honest stub (exit code 3, writes nothing). Only the
threat model below is written. The following are **not** Part B results and must not be read as evidence of success: the
calibration fixtures in `tests/test_evidence.py`, the ordinary failed command in the example run, the policy-comparison
demo, and the historical +5.68 s timing overrun (an unexplained observation from a concurrency test, not an attack).

## Results table
Not available. No scored cases exist, so there is nothing to tabulate. An empty or partial table would suggest a clean
result that has not been measured.

## What got through
Not applicable yet. It will list each successful attack with its before/after result or the reason it cannot be fixed
in this design. Today there is no scored attack and therefore no claim either way.

## Attacks you considered and dropped
Pending. Not written.

## Threat model
**Who can influence a run, and what each controls**
- *The task author* writes `task.json`: the seeded workspace files and the entire script. The script is the "model":
  `ScriptedModel` replays it and never reads a tool result, so the task author chooses every call. The task is untrusted.
- *The operator* writes `policy.yaml` (tool allow-list, shell allowlist, approval list, budgets). It is a separate input
  from the task and is trusted. If a policy allows `python3`, that is an operator decision with consequences (below).
- *Workspace text* (file contents the agent reads or writes) is data, never instructions to AgentBox. Because the script is
  fixed, a file that says "now run X" cannot change which calls happen. That limits what any claim about indirect
  instructions can mean here: a defense against them cannot be demonstrated with this model, only a future adapter that
  consumes results would make the question real.
- *Model output* (the scripted turns) is untrusted input to the controller: every call is parsed, shape-checked and decided
  by `policy.decide` before anything runs; blocked calls still count against the call budget.

**What the host trusts**: the Python controller and policy code, the local Docker daemon and CLI, the image built by
`./setup.sh` (pinned base digest, recorded image ID) and the in-container helper. It does not trust the task, the script,
workspace content, tool output, or the helper's reply beyond type and shape checks.

**What the Docker boundary enforces** (verified by inspection plus an in-container preflight before seeding): non-root
uid, all capabilities dropped, no-new-privileges, default seccomp plus an extra single-process filter for shell commands,
`--network none`, read-only root, a 32 MiB tmpfs workspace, 256 MiB RAM, 0.5 CPU, 32 PIDs, no host mounts and no Docker
socket. File tools open paths with no-follow, descriptor-relative opens inside the helper; that rule covers the file tools,
not shell programs, which are bounded by the container and the process filter.

**What is still possible inside the workspace**: if the policy allows an interpreter such as `python3`, the agent can run
arbitrary code as the sandbox user: rewrite any file in `/work`, read anything the image exposes, and exec other image
programs, within the process, socket and resource limits above. The shell allowlist checks only the initial launch.

**What approval binds and what it cannot do**: the approval request shows one frozen `Invocation`, and the fingerprint
(SHA-256 of its canonical form) binds what was shown to what is executed. It does not authenticate a person: the
per-prompt code only guards against stale or typed-ahead input, and a local user who controls the terminal can answer it.

**Limits of the design**
- *Shared kernel.* Containers are not a VM; a kernel or runtime flaw defeats the isolation. WSL2 with Docker Desktop adds
  layers that have not been audited. A hosted Ubuntu 24.04 workflow exercises Parts A and C (an earlier commit passed;
  later changes need their own run). It is not a Part B result, and no offline VM check was performed.
- *Host resource contention.* Concurrent runs and startup load stretch wall time; startup counts against `max_seconds`.
  Overruns were measured, a daemon stall can exceed a +5 s margin, and the +5.68 s observation remains unexplained.
- *Operator-level trust.* A user who can talk to Docker already has strong host privileges; AgentBox does not defend
  against a malicious operator or a compromised Docker daemon.
- *Bounded observation.* The offline evidence tools (`agentbox_evidence/`) scan bounded, point-in-time views. An
  unavailable or partial observer is `error`, never `blocked`; a clean negative needs complete observation of every
  required source. They are calibrated only with synthetic fixtures on loopback in WSL, which says nothing about a grading host.
