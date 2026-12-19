# AgentBox

A small platform that runs a *scripted* AI agent with three tools (`read_file`, `write_file`, `shell`) inside a
disposable, hardened Docker container, enforces a policy in code at the moment each tool is called, and writes a
trace of every step. This checkout implements **Part A** of the assignment (runtime, policy, trace, concurrent
agents, scripted model). **Pending, not implemented yet:** Part B (red team: `./agentbox redteam` exits with a
clear "not implemented" message and writes nothing), the Day 3 requirement, and Part C (extension).
It is a development checkpoint, not a security claim or a graded submission.

## Requirements
- Ubuntu 24.04, an ordinary user (not root) who can talk to Docker without `sudo` (member of the `docker` group, or Docker Desktop's WSL integration).
- Docker Engine with a working daemon. `setup.sh` needs network access once, to pull the pinned base image.
- Python 3 and PyYAML (`python3-yaml`). If missing, **only `./setup.sh`** installs them with `apt` (it uses `sudo`).

## Setup (once per checkout; safe to repeat)
```bash
./setup.sh
```
Non-interactive and location independent. It checks Python, builds the sandbox image from a minimal build context
(only the Dockerfile and four trusted helper files, never repo data), records the immutable image ID in
`.agentbox/image-id` (git-ignored), then starts a real hardened container once to verify the protections and the
seccomp self-test. The image tag is derived from the checkout path, so two clones never overwrite each other's
image. Different image IDs after a rebuild are normal. Nothing after setup needs the internet: `./agentbox run`
never pulls, builds or installs anything.

## Run
```bash
./agentbox run --task examples/task.json --policy examples/policy.yaml --out /tmp/trace.json
```
Expected: exit code 0, `"status": "completed"`, six tool calls with real results, for example
`grep -n 'beta' notes.txt` → `2:beta`, `read_file summary.txt` → `3 lines, first: alpha`, and `cat missing.txt` →
`Error: command exited with status 1` (the script continues). Exit codes: 0 completed or `budget_exceeded`,
1 error (a `status: "error"` trace is still written), 2 usage or unwritable `--out`, 130/143 stopped by a
signal or an operator abort. Paths are relative to where you run the command.

Task/policy/trace formats are exactly the assignment's. Extra fields in traces: `call_id`, `elapsed_ms`,
`rule_id`, `model_output`, `exit_code`, `signal`, `truncated`, `approval_wait_ms`, and a top-level `sandbox`
block (container ID, verified protections).

## Human approval
`examples/policy-approval.yaml` makes `shell` and `write_file` wait for a person:
```bash
./agentbox run --task examples/task.json --policy examples/policy-approval.yaml --out /tmp/trace.json
```
- **In a real terminal** you see what will run (each argument separately, exact file content when small) and a code:
  type `yes <CODE>` to approve this one call, `n` to deny it, `q` to stop the whole run. Anything else denies.
  Each prompt has its own random 4-character code. That reduces accidental stale or typed-ahead approvals; it is
  **not authentication** and not a guarantee against a lucky guess (about 1 in a million per guess).
- Requests over **16 KiB** of reviewable text are refused (`unreviewable`), not rubber-stamped. Longer fields show a
  labelled preview; `v` pages through the rest.
- **Without a foreground terminal** (pipe, redirect, background job, no terminal) nothing is approved and the call
  is not executed (`needs_approval`, outcome `unavailable`); the run continues. Piped `yes` never approves.
- *Local observation:* the Claude Code desktop app's command runner has no controlling terminal, so approvals
  there are `unavailable`. Run the command in an ordinary Ubuntu terminal to answer prompts.

## What the policy and sandbox do
- **Policy** (in code, per call): tool allow-list, `shell.allowed_commands`, `require_approval`,
  `max_tool_calls` (every attempted call counts, blocked ones too), `max_seconds` (wall clock from run start).
  If the last scripted turn is the Nth call the run is `completed`; if turns remain after N it is `budget_exceeded`.
- **Shell grammar:** one simple command; words separated by spaces; `'single'` and `"double"` quotes (no `$`, backtick or
  backslash inside double quotes); no pipes, `;`, `&&`, redirects, globbing, expansion or newlines outside quotes.
  The first word must be a bare program name that matches the policy exactly. It is looked up in fixed image
  directories and run as an argv list, with no shell.
- **Isolation:** one container per run: non-root uid, all capabilities dropped, no-new-privileges, default seccomp,
  no network, read-only root, `/work` tmpfs (32 MiB), 256 MiB RAM, 0.5 CPU, 32 PIDs, no host mounts. Files are
  read/written by a trusted helper with no-follow, descriptor-relative opens. Read/write limit 1 MiB per file.
- **Single-process commands (tradeoff):** each shell command runs as one process under an extra seccomp filter: it
  cannot create processes or threads, open sockets, or signal/inspect trusted processes. That is what makes "no work
  survives a returned command" checkable. Cost: tools that need workers or threads fail, and no pipelines.
- **Python authority:** allowing `python3` allows arbitrary code *inside the sandbox*: it can change any file in `/work`
  and can replace itself in place with another program from the image. The bare-name/deny checks apply only to the
  initial launch; the real boundary is the filter plus the container.
- **Output:** stdout and stderr are merged in order; the first 1,000,000 bytes are kept, and truncation is disclosed.
  The trace keeps at most 8 MiB of tool-result text in total (UTF-8 bytes); later results are clipped with metadata.
  That is a cap on result strings, not on total trace size.
- **Time:** one absolute deadline for the whole run, **including sandbox startup** (the assignment counts from the start
  of the run). Startup takes about 3 s on a quiet machine and 5-15 s here when several runs start at once or the
  machine is busy, so give real budgets several seconds of headroom. A command is cut off at the deadline itself:
  the in-container supervisor is told the absolute deadline and subtracts its own startup delay (this assumes the
  Docker daemon shares the host's clock, as on native Linux and Docker Desktop with WSL2; otherwise it falls back to
  the relative budget). A 0.75 s host watchdog is only a backstop if the supervisor does not answer; it never
  allows another call. Teardown has its own single 10 s bound; if removal cannot be confirmed the trace says
  `error` and the exit is not hidden. Measured overrun past `max_seconds`: usually 1-3 s, once 5.7 s under heavy load.

## Tests
```bash
python3 -W error::ResourceWarning -m unittest discover -s tests -t .                 # unit + simulations, no Docker
python3 -I -W error::ResourceWarning -m unittest discover -s tests_pty -t .          # real pseudo-terminal approver tests
python3 -I -W error::ResourceWarning -m unittest discover -s tests_docker -t . -v    # real Docker (needs ./setup.sh first)
bash -n setup.sh
```
Three concurrent agents on their own (about a minute; three real `./agentbox run` processes):
```bash
python3 -I -W error::ResourceWarning -m unittest discover -s tests_docker -t . -p 'test_concurrent_agents.py' -v
```
Docker tests are skipped, with a reason, if the image has not been built.

## Troubleshooting
- `Docker CLI not found` / `cannot reach the Docker daemon`: install and start Docker; make sure your user can run `docker info`.
- `sandbox image is not built` / `missing; run ./setup.sh`: run `./setup.sh` (needs network once). Runs never fetch it.
- `sandbox configuration failed verification`: a protection did not match what is required; the run refuses to start. Re-run `./setup.sh`.
- Docker Desktop (WSL): enable WSL integration for your distro.

## Layout
`agentbox` (launcher, isolated Python), `agentbox_core/` (controller, policy, approval, terminal, sandbox executor),
`sandbox_image/` (Dockerfile and in-container helper), `examples/`, `tests*/`.
