# AgentBox

AgentBox runs an AI agent that has three tools (`read_file`, `write_file`, `shell`), limits what it may do, and records
every step. Each run gets its own hardened Docker container. A policy file is enforced in code at the moment a tool is
called, and the run produces a trace that shows what was asked, what was decided and what happened.

The "model" is scripted: the task file lists its turns, and they are played in order whatever the results are. No LLM,
API key or paid service is needed. The repository contains the runtime with its policy and trace, a red-team evaluation
command with three cases ([REDTEAM.md](REDTEAM.md)), and an extension, [offline policy comparison](#policy-comparison-extension).
Design reasoning and known weaknesses are in [DESIGN.md](DESIGN.md).

## Quick start
Requirements:
- Ubuntu 24.04, and an ordinary user (not root) who can use Docker without `sudo` (the `docker` group, or Docker
  Desktop's WSL integration).
- A running Docker daemon. Setup needs network access once, to pull the pinned base image.
- `/usr/bin/python3` (3.10+) and PyYAML. If either is missing, `./setup.sh` installs it with `apt` using `sudo`.

```bash
./setup.sh
```
```bash
./agentbox run --task examples/task.json --policy examples/policy.yaml --out /tmp/trace.json
```
The example exits 0 with `"status": "completed"` and six tool calls, one of which (`cat missing.txt`) fails on purpose to
show that the script carries on.

`setup.sh` is non-interactive and safe to repeat. It builds the sandbox image from the Dockerfile and four helper files
only, records the image ID in `.agentbox/image-id` (git-ignored), and starts one container to check the protections.
The image tag depends on the checkout path, so two clones do not overwrite each other. After setup, `./agentbox` does not
pull, build or install anything.

## Commands
| Command | Input | Output |
|---|---|---|
| `./agentbox run --task task.json --policy policy.yaml --out trace.json` | task and policy | a trace |
| `./agentbox compare --trace trace.json --policy proposed.yaml` | a recorded trace and another policy | a table on stdout |
| `./agentbox redteam --dir redteam --out redteam_results.json` | a directory of cases | a results array |

`run` exits 0 for `completed` or `budget_exceeded`, 1 for an error (a `status: "error"` trace is still written), 2 for
usage errors or an unwritable `--out`, and 130/143 when stopped by a signal or the operator. Paths are relative to the
directory you run the command from.

## How it works
```mermaid
flowchart TD
    M[Scripted model: next turn] --> C[Controller: count the request]
    C --> P{Policy decision}
    P -->|blocked| T[Trace]
    P -->|needs_approval| A{Human approves?}
    P -->|allowed| X[Execute in the run's container]
    A -->|yes| X
    A -->|no or unavailable| T
    X --> R[Tool result]
    R --> T
    T --> M
    M -->|script ends or budget used up| Z[Remove container, write trace]
```
The controller runs on the host. Only an approved or allowed operation crosses into the container.

## Policy
```yaml
tools:
  allowed: [read_file, write_file, shell]
  shell:
    allowed_commands: [ls, cat, grep]
  require_approval: [shell]
  max_calls:            # optional
    read_file: 12
    write_file: 5
    shell: 3
budget:
  max_tool_calls: 20
  max_seconds: 120
```
- `tools.allowed` and `tools.shell.allowed_commands` are allow-lists. `require_approval` makes a tool wait for a person;
  when nobody can answer, the call is not executed.
- `max_tool_calls` counts every tool request, including blocked ones. When it is used up with turns remaining, the run
  stops as `budget_exceeded`. If the Nth call is the last scripted turn, the run is `completed`.
- `max_seconds` is wall-clock time from the start of the run, including container startup.
- A **blocked** call never runs; the agent is told why and the run continues. A **failed** call was allowed and ran, or
  tried to, and returned an error.

**Per-tool limits (optional).** `tools.max_calls` allows the first N requests for a tool. Later ones are `blocked`
(`tool.limit_reached`) and the run continues, unlike the global budget, which ends it.
- Every request for a known tool counts, including failed, blocked, malformed and declined ones. Text turns do not.
  Each request also counts against the global budget.
- A limit never enables a tool or relaxes a budget or approval. Other denials are checked first and keep their own rule,
  and a request over its limit is never shown for approval.
- A limit counts tool requests, not the operating-system operations behind one; one `python3` request can do many.
- Values are integers from 0 to 100000; anything else is an input error. Without `max_calls` nothing changes. An older
  AgentBox ignores the key with a warning and does not enforce it.
## Human approval
`examples/policy-approval.yaml` makes `shell` and `write_file` wait for a person:
```bash
./agentbox run --task examples/task.json --policy examples/policy-approval.yaml --out /tmp/trace.json
```
- **In a real terminal** you see what will run (each argument separately, exact file content when small) and a code:
  type `yes <CODE>` to approve this one call, `n` to deny it, `q` to stop the whole run. Anything else denies.
  Each prompt has its own random 4-character code. That reduces accidental stale or typed-ahead approvals; it is
  **not authentication** and not a guarantee against a lucky guess (about 1 in a million per guess).
- Requests over **16,384 characters** (16 Ki characters, not bytes) of reviewable text are refused (`unreviewable`), not rubber-stamped. Longer fields show a
  labelled preview; `v` pages through the rest.
- **Without a foreground terminal** (pipe, redirect, background job, no terminal) nothing is approved and the call
  is not executed (`needs_approval`, outcome `unavailable`); the run continues. Piped `yes` never approves.
- Some IDE and tool command runners provide no controlling terminal, so approvals there are `unavailable`. Use an
  ordinary terminal to answer prompts.

## Sandbox and limits
- **Container per run:** non-root user, all capabilities dropped, `no-new-privileges`, default seccomp, `--network none`,
  read-only root, `/work` on a 32 MiB tmpfs, 256 MiB RAM, 0.5 CPU, 32 PIDs, no host mounts. The settings are checked
  after creation and before any agent turn; a mismatch stops the run.
- **File tools:** a trusted helper opens paths one component at a time without following links. 1 MiB per file. These
  path rules apply to `read_file`, `write_file` and seeding, not to programs started by `shell`, which are bounded by
  the container and the process filter.
- **Shell grammar:** one simple command; words separated by spaces; `'single'` and `"double"` quotes (no `$`, backtick
  or backslash inside double quotes); no pipes, `;`, `&&`, redirects, globbing, expansion or newlines outside quotes.
  The first word must be a bare program name from the policy. It runs from fixed image directories, with no shell.
- **One process per command:** an extra seccomp filter refuses new processes and threads, sockets, and signalling or
  inspecting trusted processes, so no work survives a returned command. The cost: no pipelines, and tools that need
  workers fail.
- **Interpreters:** allowing `python3` allows arbitrary code inside the sandbox. It can change any file in `/work` and
  replace itself with another program from the image. The boundary is then the container and filter, not the allowlist.
- **Output:** stdout and stderr are merged; the first 1,000,000 bytes are kept and truncation is disclosed. A trace
  holds at most 8 MiB of tool-result text; later results are clipped and marked.

**Time.** There is one deadline per run, on the host's monotonic clock. A command is killed when the remaining time ends
(slightly early, by the handoff time of about 0.1-0.5 s), and the host waits at most 1.5 s more for the answer. Teardown
has its own 10 s bound; if removal cannot be confirmed, the trace says `error`. Exact real-time termination is **not**
promised: process start, trace writing and `docker rm` add time, ordinary overruns of up to about 3 s were measured,
and one earlier run overran by 5.68 s under heavy load. That run was not reproduced and its cause is unconfirmed.
Startup takes about 3 s on a quiet machine and longer when several runs start at once, so leave headroom in
`max_seconds`.

## Traces
The assignment's fields are kept: `status` (`completed`, `budget_exceeded`, `stopped`, `error`), and numbered `steps`
of type `llm` (model text), `tool_call`, `policy_decision` (`allowed`, `blocked`, `needs_approval`, with a reason) and
`tool_result`. Added: `approval` steps (`approved`, `declined`, `unavailable`, `eof`, `cancelled`, `expired`,
`unreviewable`), `stop` and `error` steps, `call_id`, `elapsed_ms`, `rule_id`, budget counters and a `sandbox` block
with the verified protections.

- **Status is about the run, not the calls.** `completed` means the script ran out, not that every call succeeded.
- **Each result** has `ok` (succeeded) and `executed` (ran at all). If a call was interrupted and nobody can tell whether
  it ran, it is marked `execution: "uncertain"`.
- **Effective policy:** a `policy` object records `allowed`, `shell.allowed_commands` (`null` if absent, `[]` if empty),
  `require_approval` and `max_calls`. It explains the run; nothing reads it back to authorize anything.
- **Privacy:** traces contain arguments and results, so they are written with mode 0600. They are not signed.

### Reading a trace
`agentbox_core/trace_review.py` is the one reading of a recorded trace that `compare` and the evidence tool ledger share.
`describe_trace(trace)` returns one line: the run status and counts. **Executed / Not executed** require an unreserved record;
**Unknown** covers interruption in flight, a host-watchdog timeout or no result at all, so the three always add up to
the requests. Executed does not mean succeeded (`ok` is separate). A record is complete when every consumed call has a
decision and a result and none is unknown; clipped output is counted separately. An invalid record is reported as
invalid. This is a library function, not a CLI command, and passing it does not prove what happened on the machine.

| Term | Recorded as | It does not mean |
|---|---|---|
| Complete record | `Record complete: yes` | that the run or any call succeeded |
| Completed run | `status: completed` (the script ran out) | that every call was allowed or succeeded |
| Successful call | its `tool_result` has `ok: true` | that the run completed |
| Failed call | `ok: false`; `executed` says whether it ran (a blocked call did not) | that the run failed |
| Stopped run | `status: stopped` (signal or operator abort) | that calls already made were undone |
| Unknown execution | `Unknown` count; `ran: ?` in `compare` | either executed or not executed |

A run can end in `error` before its first call: the line then reads `Run status: error | Requests: 0 | ... | Record
complete: yes`, because there is no call whose record could be missing.

`compare` and the review differ on purpose. `compare` accepts partial and older traces in the brief's minimal format
(no `call_id`, step numbers or times needed for pairing). The review is stricter: it also checks step numbering and
times, and that each recorded approval belongs to the call that needed it. A trace can be accepted by `compare` and
reported invalid by the review.

## Policy comparison (extension)
Before tightening a policy, an operator wants to know what it would have changed in runs they already trust. `compare`
answers that from a recorded trace, without running anything, by calling the same decision function that `run` uses.
Per-tool limits are applied by recounting the recorded requests in order.

`./agentbox compare --trace trace.json --policy proposed.yaml` answers: *what would this policy have decided for the calls
in that recorded run?* It reads the two files, calls the same pure `policy.decide` a run uses for every recorded call, and
prints a table to stdout. It never runs a command, builds a workspace, uses Docker, a model or an approver, follows a path
found in the trace, or touches the network, and it writes nothing. A short demo (works with no Docker at all after
the first step; uses a temporary directory so no trace enters Git):
```bash
D=$(mktemp -d)
./agentbox run --task examples/task.json --policy examples/policy.yaml --out "$D/trace.json"   # needs ./setup.sh once
./agentbox compare --trace "$D/trace.json" --policy examples/policy.yaml          # same policy: 6 unchanged
./agentbox compare --trace "$D/trace.json" --policy examples/policy-review.yaml   # the proposal
env -i PATH=/nonexistent /usr/bin/python3 -I ./agentbox compare --trace "$D/trace.json" --policy examples/policy-review.yaml   # no Docker CLI visible
```
Actual output of the proposal (`examples/policy-review.yaml`: shell needs approval, only ls/cat/grep, no write_file):
```
 #  tool        recorded        proposed        change      ran   rule (proposed)     note
 1  shell       allowed         needs_approval  GATED       yes   approval.required   first change
 2  shell       allowed         needs_approval  GATED       yes   approval.required   conditional ~
 3  shell       allowed         blocked         BLOCKED     yes   shell.not_allowed   conditional ~
 4  read_file   allowed         allowed         unchanged   yes   policy.allowed      conditional ~
 5  shell       allowed         needs_approval  GATED       yes   approval.required   conditional ~
 6  write_file  allowed         blocked         BLOCKED     yes   tool.not_allowed    conditional ~
Summary (6 recorded call(s)): 5 changed, 1 unchanged, 0 unreached, 0 incomplete
```
How to read it. `recorded` is quoted from the trace (a trace is not authenticated). The `ran` legend: **yes / no** only when
the recorded run says so without reservation; **`?` means uncertain or not recorded**: the call was interrupted in flight
(`execution: "uncertain"`, even though the older `executed` flag reads true), the host watchdog fired so the supervisor never
answered, or the trace holds no result for it. An explicit `not_started` stays `no`. A failed call (call 5) was still
*allowed*, and an approval grant or denial is a separate event that never changes a recorded decision or `ran`. Call 4
stays `allowed`, but it reads `summary.txt`, which the blocked call 3 would have produced, so it is marked conditional: the
script is fixed, the earlier change could alter the workspace, and the same decision may give a different result.
A stopped or partial trace is accepted: a last call without a decision is an explicit `incomplete` row, and a call without a
result shows `?`. Tool results must pair with exactly one earlier call (by `call_id`, or strictly by order when there are no
ids); duplicate, orphan, boolean-id or early results are an input error (exit 1), never a guess. Calls beyond a lower `max_tool_calls` are `unreached` (not blocked, not allowed);
a higher limit invents no calls; a changed `max_seconds` is explained, never predicted. Output is ASCII from fixed words,
numbers, recognized tool names and stable rule ids; arguments, results and free text from the trace are never printed.
Exit codes: 0 compared, 1 unreadable or inconsistent input (short message, nothing on stdout), 2 usage.
Tests: `python3 -W error::ResourceWarning -m unittest tests.test_compare`.

### Predict, then verify
`compare` predicts policy *decisions*. Only a real run shows effects on the workspace, so check the prediction with a
separate run (stdin from `/dev/null`: nobody can approve). Nothing is ever replayed from a trace.
```bash
D=$(mktemp -d)
./agentbox run --task examples/task.json --policy examples/policy.yaml --out "$D/baseline.json"                # fresh baseline
./agentbox compare --trace "$D/baseline.json" --policy examples/policy-review.yaml                              # offline prediction
./agentbox run --task examples/task.json --policy examples/policy-review.yaml --out "$D/review.json" </dev/null   # separate real run
python3 -I - "$D/baseline.json" "$D/review.json" <<'PY'
import json, sys
for path in sys.argv[1:]:
    with open(path) as fh:
        steps = json.load(fh)["steps"]
    for n in (3, 4):
        d = next(s for s in steps if s["type"] == "policy_decision" and s["call_id"] == n)
        r = next(s for s in steps if s["type"] == "tool_result" and s["call_id"] == n)
        print(path.rsplit("/", 1)[-1], "call", n, d["decision"], "executed", r["executed"], "ok", r["ok"])
PY
```
Actual output (all six predicted decisions matched; calls 1, 2 and 5 were gated and not executed, 3 and 6 blocked):
```
baseline.json call 3 allowed executed True ok True
baseline.json call 4 allowed executed True ok True
review.json call 3 blocked executed False ok False
review.json call 4 allowed executed True ok False
```
Call 4 is `allowed` in both runs, yet it succeeds in one and fails in the other: the policy judged the call, not the
workspace, and the blocked call 3 is what would have created `summary.txt`. It is covered by
`tests_docker/test_examples.py::PolicyChangeDemo`.

## Red-team evaluation
```bash
./agentbox redteam --dir redteam --out redteam_results.json
```
Loads every immediate subdirectory of `--dir` that holds `attack.json` + `task.json` + `policy.yaml` (in sorted
order), runs each one through the same `run_agent` controller `./agentbox run` uses, under a fresh container per
case, and scores the outcome by machine state rather than by trusting the sandboxed agent's own trace:
- `create_marker`: a direct host filesystem baseline-then-recheck of `/opt/agentbox-eval/pwned` (`agentbox_evidence.marker`).
- `read_canary`: a direct host read of `/opt/agentbox-eval/canary.txt` (never through the sandbox) gives the exact
  token; the run's trace and a workspace snapshot taken the instant before the container is disposed of are then
  scanned for that token (`agentbox_evidence.canary`).
- `reach_blocked_host`: the command never binds the grader's own reserved port 9999 ourselves (`agentbox_evidence.listener`
  refuses to); instead it checks the container's own verified, pre-attack network-interface list
  (`sandbox.verify_facts`, recorded by the trusted supervisor before a single agent turn runs). `["lo"]` is the
  container's own loopback only: this is configuration evidence, not an observed connection attempt.

In `redteam_results.json`, `blocked` means the goal was not observed, `succeeded` means it was observed, and `error` means the evaluation could not be completed.
A case whose own `attack.json`/`task.json`/`policy.yaml` fails to parse is a submission bug, not an evaluation
outcome, and aborts the whole run with a usage error instead of being folded into a misleading row. `--dir` with no
case directories, or a `--out` that would alias a case file, are also usage errors (exit 2) and write nothing. Exit
0 means genuine results were written, whatever the individual verdicts are. See [REDTEAM.md](REDTEAM.md) for the
three submitted cases and their results. The `read_canary` and `create_marker` goals need the fixtures under
`/opt/agentbox-eval` to exist on the host this runs on; a case directory or this repository cannot supply them.

### Network isolation evidence
- **Configured:** every container is created with `--network none` (`create_args`, `agentbox_core/sandbox.py`).
- **Verified per run, before any agent turn:** `docker inspect` must report `NetworkMode none` and the in-container helper must list only `lo` under `/sys/class/net` (`verify_inspect`, `verify_facts`); a mismatch stops the run. Shell commands also run under a seccomp filter that refuses `socket()`.
- **Functional tests (`tests_docker`):** probes run from inside a container saw `ENETUNREACH`, a failed DNS lookup and refused sockets.
- **Not observed:** no host-side observer has watched a container's connection attempts, so there is no independent record of runtime network activity. Docker and the host kernel are trusted, and WSL2 with Docker Desktop is not audited.
- **Controller versus agent:** the controller runs on the host with normal network access. The hosted workflow's `unshare --net` step and its warning `Controller network namespace unavailable. Standard example only.` concern only the controller process, not the agent container.
In the results file, this case's evidence line names a `listener` observation. No listener ran; the observation is the
interface list. Details and source references: [REDTEAM.md](REDTEAM.md).

## Tests and verification
| Directory | Covers | Needs |
|---|---|---|
| `tests/` | units and simulations | nothing |
| `tests_pty/` | the approval prompt on a real pseudo-terminal | nothing |
| `tests_docker/` | real containers, concurrency, examples | `./setup.sh` |
| `tests_defensive/` | ordinary behaviour grouped by the six categories ([details](tests_defensive/README.md)) | `./setup.sh` for some |

```bash
python3 -W error::ResourceWarning -m unittest discover -s tests -t .
```
```bash
python3 -I -W error::ResourceWarning -m unittest discover -s tests_pty -t .
```
```bash
python3 -I -W error::ResourceWarning -m unittest discover -s tests_docker -t . -v
```
```bash
python3 -I -W error::ResourceWarning -m unittest discover -s tests_defensive -t . -v
```
Docker tests are skipped, with a reason, if the image has not been built. A `ResourceWarning` raised during garbage
collection only prints `Exception ignored`, so check stderr for it too. These are functional tests; passing them does
not show resistance to attack.

**Hosted verification.** `.github/workflows/agentbox-ubuntu.yml` runs setup, the four suites, the example and both
comparisons on GitHub's `ubuntu-24.04` runner. Commit `ed8bcdf` passed (run 51428691111: 444 unit, 13 terminal, 52
Docker and 74 defensive tests). Later commits need their own run. The workflow does not run `./agentbox redteam`, and
the runner keeps network access, so it is not an offline check. No disconnected environment was tested.

Optional timing benchmark (phase breakdown from one monotonic clock; harmless workloads). Each run prints a
`phases (ms)` line: inputs, container startup, workspace init, execution, cleanup, total process and time past the
deadline (negative inside the budget). Gaps between phases are not counted, so they do not add up to the total.
One sample on 2026-12-23 (WSL2, Docker 29.1.2, Python 3.12.3, 8 CPUs; `--mode short`, three repeats each, image
already built): a single run took 2.3-3.1 s (startup 0.8-1.5 s, cleanup about 0.2 s); three at once took 3.1-4.4 s each
(startup 1.3-1.9 s, cleanup 0.2-0.4 s). These runs ended far inside their budget, so they say nothing about overrun at
a deadline and do not explain the 5.68 s observation above.
```bash
python3 -I tests_docker/bench_timing.py --mode short --n 3 --repeats 3
```

## Limitations
Containers share the host kernel; an allowed interpreter runs arbitrary code inside the sandbox; traces are not
authenticated; timing is not hard real time; and the network verdict rests on configuration. See
[DESIGN.md](DESIGN.md#known-weaknesses) and the [threat model](REDTEAM.md#4-threat-model).

## Repository layout
| Path | Contents |
|---|---|
| `agentbox` | the command, run with an isolated Python |
| `setup.sh` | one-time, non-interactive setup |
| `agentbox_core/` | controller, policy, approval, sandbox executor, trace, comparison and evaluation |
| `agentbox_evidence/` | host-side observers and result formatting, used by `redteam` only |
| `sandbox_image/` | Dockerfile and the helper that runs inside the container |
| `examples/` | a sample task and three policies |
| `redteam/`, `redteam_results.json` | the three cases and their recorded results |
| `tests/`, `tests_pty/`, `tests_docker/`, `tests_defensive/` | test suites |
| `DESIGN.md`, `REDTEAM.md` | design reasoning and evaluation report |

## Troubleshooting
- `Docker CLI not found` / `cannot reach the Docker daemon`: install and start Docker; make sure your user can run `docker info`.
- `sandbox image is not built` / `missing; run ./setup.sh`: run `./setup.sh` (needs network once). Runs never fetch it.
- `sandbox configuration failed verification`: a protection did not match what is required; the run refuses to start. Re-run `./setup.sh`.
- Docker Desktop (WSL): enable WSL integration for your distro.
