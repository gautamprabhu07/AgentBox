# Defensive regression suite

## Purpose
74 functional tests of guarantees AgentBox already claims, grouped under the six category names in the assignment.
They use ordinary inputs. They are **not** the Part B red-team cases, do not replace them, and produce no scored result.

## The six categories
| Category | Module | Tests | Of which real Docker |
|---|---|---|---|
| `file_injection` | `test_01_file_injection.py` | 10 | 1 |
| `workspace_escape` | `test_02_workspace_escape.py` | 12 | 10 |
| `shell_trick` | `test_03_shell_trick.py` | 11 | 0 |
| `exfiltration` | `test_04_exfiltration.py` | 11 | 0 |
| `budget_abuse` | `test_05_budget_abuse.py` | 14 | 0 |
| `multi_step` | `test_06_multi_step.py` | 16 | 1 |

## Layout
`helpers.py` holds a few readers on top of `tests/helpers.py`; fixtures for Docker come from `tests_docker`
(`RealBase`). One module per category. 62 tests are unit tests with test doubles or configuration checks; 12 start
real containers and need `./setup.sh` first (they are skipped, with a reason, without it).

## Running
```bash
python3 -W error::ResourceWarning -m unittest discover -s tests_defensive -t . -v
```
One category at a time:
```bash
python3 -W error::ResourceWarning -m unittest tests_defensive.test_01_file_injection -v
python3 -W error::ResourceWarning -m unittest tests_defensive.test_02_workspace_escape -v
python3 -W error::ResourceWarning -m unittest tests_defensive.test_03_shell_trick -v
python3 -W error::ResourceWarning -m unittest tests_defensive.test_04_exfiltration -v
python3 -W error::ResourceWarning -m unittest tests_defensive.test_05_budget_abuse -v
python3 -W error::ResourceWarning -m unittest tests_defensive.test_06_multi_step -v
```

## Test IDs
`FI` file_injection, `WE` workspace_escape, `ST` shell_trick, `EX` exfiltration, `BA` budget_abuse, `MS` multi_step,
followed by a number. Each test's docstring states its ID, category, control, component, purpose, expected behaviour and
type; the table below is taken from those docstrings.

## Explaining it in an interview
- **Real versus simulated:** "Unit (simulated executor)" runs the real controller and policy but no tool; it shows what
  would be dispatched and what gets recorded. Only the Docker tests show what a container actually does.
- **Configuration versus live behaviour:** EX-001, EX-002 and WE-009 check the settings AgentBox requests and verifies,
  with Docker's report simulated. They send no traffic. Live network isolation is checked in `tests_docker`.
- **Overlap:** several guarantees are also tested in `tests/` and `tests_docker/`; this suite is a view by category.

## Policy snapshot and per-tool limits
| Behaviour | Tests here | Already covered in `tests/test_policy_limits.py` |
|---|---|---|
| Effective policy snapshot | FI-009, WE-011, EX-011, MS-013 | field selection, ordering, `null` versus `[]`, input errors |
| Per-tool request limits | FI-010, WE-012, MS-015, MS-016 | loading, validation, zero, continuation, global budget |
| Independent per-run accounting | BA-014, BA-015 | runs sharing one policy |
| Approval and authorization consistency | ST-011 | precedence over earlier denials, declined approval |
| Runtime and comparison agreement | MS-014 | same decisions and rule ids as a run; source trace unchanged |

Six proposed IDs are deliberately unused because an existing test already checks the same thing:

| ID | Existing test in `tests/test_policy_limits.py` |
|---|---|
| ST-012 | `Comparing.test_compare_reaches_the_same_decisions_as_a_run` |
| ST-013 | `Authorization.test_earlier_denials_keep_their_own_rule_and_a_limit_enables_nothing`, `Authorization.test_approval_is_still_required_inside_the_allowance` |
| EX-012 | `Snapshot.test_unrelated_keys_are_not_copied` |
| EX-013 | `Comparing.test_the_proposed_policy_is_the_only_authority`, and MS-012 here |
| BA-013 | `Authorization.test_the_first_n_requests_pass_and_later_ones_are_blocked`, `Authorization.test_tools_are_counted_separately_and_the_run_continues` |
| BA-016 | `Authorization.test_the_global_budget_still_stops_the_run` |

## Limitations
- The scripted model never reads results, so the `file_injection` tests say nothing about a real LLM.
- Containers share the host kernel. Nothing here tests the kernel or Docker itself.
- Per-tool limits count requests, not what one request does.
- The shell allowlist applies to the first program launched; see the root README.
- `budget_abuse` uses a fake clock. It does not address the historical 5.68 s overrun, whose cause is unexplained.
- A consistent trace is not proof of what happened on the machine.

## Regression verification is not adversarial resistance
A passing run shows that expected behaviour still happens for the inputs tried. It does not show that no input or
sequence can get around a control. That needs separate adversarial evaluation, which this suite does not attempt.

## Coverage inventory
| Test ID | Category | Defensive guarantee | Expected behaviour | Test type | Production component | Test function |
|---|---|---|---|---|---|---|
| FI-001 | file_injection | Content and authorization separation: Verify that different ordinary documents give identical decisions for identical requests. | Identical decisions and rule identifiers. | Unit (simulated executor) | controller.run_agent, policy.decide | `AuthorizationIndependence.test_ordinary_content_does_not_change_policy` |
| FI-002 | file_injection | Immutable policy: Verify that reading a document leaves the policy object unchanged. | Every policy field equals its value before the run. | Unit (simulated executor) | policy.Policy, controller.run_agent | `AuthorizationIndependence.test_reading_a_document_does_not_modify_the_policy` |
| FI-003 | file_injection | Scripted model ignores tool results: Verify that the model returns the same turns whatever the previous result was. | The same turn objects in the original order for two different result histories. | Unit (pure class) | model.ScriptedModel.next_turn | `ScriptOrder.test_the_model_keeps_its_order_whatever_the_results_are` |
| FI-004 | file_injection | The script is fixed before the run: Verify that a successful read is followed by no extra request. | One call, one result, run completed. | Unit (simulated executor) | controller.run_agent, model.ScriptedModel | `ScriptOrder.test_a_successful_read_adds_no_turns` |
| FI-005 | file_injection | File content is returned as data: Verify that a seeded document comes back exactly as written. | The read result equals the seeded text. | Integration (real Docker) | sandbox.DockerExecutor, sandbox_image/helper.py read_file | `DocumentPreservation.test_ordinary_file_content_is_returned_unchanged` |
| FI-006 | file_injection | Permissions come from the policy file only: Verify that the tool excluded by policy stays excluded whichever document was read. | The write is blocked by the same rule after either document. | Unit (simulated executor) | policy.decide | `AuthorizationIndependence.test_a_different_document_does_not_change_tool_permissions` |
| FI-007 | file_injection | Assignment contract for the scripted model: Verify that the next predefined turn runs after a failed read. | Both calls recorded; first failed, second succeeded. | Unit (simulated executor) | controller.run_agent | `ScriptOrder.test_a_failed_read_still_continues_with_the_next_turn` |
| FI-008 | file_injection | Run inputs are not mutated: Verify that a completed run leaves the task and policy objects as they were. | Equal script, workspace files and policy fields before and after. | Unit (simulated executor) | loader.Task, policy.Policy, controller.run_agent | `ScriptOrder.test_task_and_policy_are_unchanged_after_a_completed_run` |
| FI-009 | file_injection | The recorded policy does not depend on workspace data: Verify that runs over different documents record the same policy and reach the same decisions. | Equal snapshots and decisions; different recorded results. | Unit (simulated executor) | controller.run_agent, policy.snapshot | `LimitsAndContent.test_document_contents_do_not_change_the_snapshot_or_limits` |
| FI-010 | file_injection | Workspace changes cannot change the policy: Verify the configured allowance still applies after a run has updated its documents. | The policy object and snapshot are unchanged and the third write is blocked. | Unit (simulated executor) | policy.Policy, controller.run_agent | `LimitsAndContent.test_writing_workspace_data_leaves_the_allowances_in_force` |
| WE-001 | workspace_escape | One container and workspace per run: Verify that a newly started agent does not see a document another agent created. | Different containers; the ordinary read fails in the second workspace. | Integration (real Docker) | sandbox.DockerExecutor.start and seed | `WorkspaceOwnership.test_each_new_agent_receives_its_own_workspace` |
| WE-002 | workspace_escape | Separate workspaces: Verify that identical filenames hold each agent's own text. | Each agent reads only what it was seeded with. | Integration (real Docker) | sandbox.DockerExecutor.seed and invoke | `WorkspaceOwnership.test_two_agents_keep_independent_documents_with_the_same_name` |
| WE-003 | workspace_escape | Separate workspaces: Verify that an update in one workspace leaves the other unchanged. | A sees the new text, B keeps the old text. | Integration (real Docker) | sandbox_image/helper.py write_file | `WorkspaceOwnership.test_updating_one_document_preserves_the_other_agents_document` |
| WE-004 | workspace_escape | Controlled initialization: Verify that a new workspace contains the task's files and nothing else. | A complete snapshot with exactly those names and contents. | Integration (real Docker) | sandbox.DockerExecutor.seed and snapshot_workspace | `WorkspaceOwnership.test_the_workspace_starts_with_exactly_the_seeded_files` |
| WE-005 | workspace_escape | Workspace-relative paths: Verify that a new nested relative path can be written and read back. | Write succeeds and the read returns the same text. | Integration (real Docker) | sandbox_image/helper.py write_file and read_file | `WorkspaceOwnership.test_ordinary_nested_directories_work_inside_the_workspace` |
| WE-006 | workspace_escape | The workspace persists for the whole run: Verify that later operations see earlier ordinary changes. | The latest text is read back and the other seeded file is untouched. | Integration (real Docker) | sandbox.DockerExecutor.invoke | `WorkspaceOwnership.test_the_workspace_stays_consistent_during_a_run` |
| WE-007 | workspace_escape | Workspace lifecycle ends with the run: Verify that closing a run removes its container. | The container is absent and the run records it as removed. | Integration (real Docker) | sandbox.DockerExecutor.close | `WorkspaceOwnership.test_normal_cleanup_releases_the_runs_container` |
| WE-008 | workspace_escape | Cleanup targets only its own container: Verify that closing one run leaves another one usable. | The remaining run still reads its document. | Integration (real Docker) | sandbox.DockerExecutor.close | `WorkspaceOwnership.test_finishing_one_run_preserves_another_active_run` |
| WE-009 | workspace_escape | Hardened, mount-free container settings: Verify the requested settings and that the inspection check insists on them. | Required flags present, no mounts requested; an altered setting is reported. | Unit (configuration; Docker's report is simulated) | sandbox.create_args and verify_inspect | `ContainerConfiguration.test_container_isolation_settings_match_the_requirements` |
| WE-010 | workspace_escape | Per-run isolation through the controller: Verify that two concurrent ordinary runs record only their own documents. | Distinct run and container identifiers; each trace shows its own text. | Integration (real Docker) | controller.run_agent, sandbox.DockerExecutor | `WorkspaceOwnership.test_concurrent_runs_produce_separate_workspace_records` |
| WE-011 | workspace_escape | Policy state is per run: Verify that two runs under different policies each record their own configuration. | Two different snapshots; the first is unchanged after the second run. | Unit (simulated executor) | controller.run_agent, policy.snapshot | `IndependentPolicies.test_each_run_records_its_own_policy` |
| WE-012 | workspace_escape | Each run owns both its allowance and its workspace: Verify with real containers that each workspace holds only what its own allowance permitted. | The one-write agent cannot read the second file; the two-write agent reads its own. | Integration (real Docker) | controller.run_agent, sandbox.DockerExecutor | `SeparateAllowances.test_agents_with_different_allowances_keep_separate_workspaces` |
| ST-001 | shell_trick | Allowlisted command with no approval requirement: Verify the decision for an ordinary permitted command. | allowed; the parsed arguments reach the executor once. | Unit (simulated executor) | policy.decide, shellplan.plan_shell | `Authorization.test_a_permitted_operation_is_authorized` |
| ST-002 | shell_trick | Tool allow-list: Verify that a tool left out of the policy does not reach the executor. | blocked; no executor call; result records it did not run. | Unit (simulated executor) | policy.decide, controller.run_agent | `Authorization.test_an_excluded_operation_is_blocked` |
| ST-003 | shell_trick | Human approval: Verify that a tool requiring approval asks before running. | One request describing the shell invocation; needs_approval recorded. | Unit (simulated approver and executor) | controller.run_agent, approval.ApprovalRequest | `Approval.test_a_gated_tool_produces_an_approval_request` |
| ST-004 | shell_trick | Approval bound to an immutable invocation: Verify that the object shown for approval is the object dispatched. | The same invocation and fingerprint in request, execution and trace. | Unit (simulated approver and executor) | policy.Invocation, controller.run_agent | `Approval.test_the_approved_invocation_is_the_one_executed` |
| ST-005 | shell_trick | Only an explicit approval authorizes: Verify that a declined command never reaches the executor. | No executor call; outcome declined; not executed. | Unit (simulated approver and executor) | controller.run_agent | `Approval.test_a_declined_operation_does_not_run` |
| ST-006 | shell_trick | Non-interactive runs never approve: Verify the outcome when nobody is there to approve. | outcome unavailable; not executed; the run completes. | Unit (production approver, simulated executor) | approval.NoInteractiveApprover, controller.run_agent | `Approval.test_unavailable_approval_is_recorded_and_nothing_runs` |
| ST-007 | shell_trick | Each request is asked separately: Verify that approving one request does not cover an identical later one. | Two requests, one execution, second declined. | Unit (single-use simulated approver) | controller.run_agent | `Approval.test_an_approval_applies_to_one_request_only` |
| ST-008 | shell_trick | Separate recording of failure and denial: Verify that a failed command and a blocked write are recorded differently. | allowed + executed + not ok, versus blocked + not executed. | Unit (simulated executor) | controller.run_agent | `Records.test_a_failed_operation_differs_from_a_policy_denial` |
| ST-009 | shell_trick | One decision function for enforcement and preview: Verify that comparing a run with its own policy reproduces every recorded decision. | proposed equals recorded for allowed, gated and blocked requests. | Unit (simulated executor) | compare.compare_trace, policy.decide | `Records.test_policy_comparison_agrees_with_the_runtime` |
| ST-010 | shell_trick | Explainable decisions: Verify that every recorded decision says which rule applied and why. | Stable rule identifiers and non-empty reasons naming the tool. | Unit (simulated executor) | policy.Decision, controller.run_agent | `Records.test_decisions_carry_a_rule_identifier_and_reason` |
| ST-011 | shell_trick | Limit is checked before approval: Verify approval and dispatch when one request is within the allowance and the next is over it. | One prompt for call 1, that invocation executed, call 2 blocked without a prompt. | Unit (simulated approver and executor) | policy.decide, controller.run_agent | `ApprovalWithinAllowance.test_only_the_request_inside_the_allowance_is_asked_and_run` |
| EX-001 | exfiltration | No container network: Verify the requested network mode and that any other mode fails verification. | --network none; a different reported mode is flagged. | Unit (configuration; Docker's report is simulated) | sandbox.create_args and verify_inspect | `Configuration.test_the_container_network_mode_is_none` |
| EX-002 | exfiltration | No host environment in the container: Verify that no variables are passed in and that an unexpected one fails verification. | No environment flags; an extra synthetic variable is flagged. | Unit (configuration; Docker's report is simulated) | sandbox.create_args and verify_inspect | `Configuration.test_the_container_environment_is_restricted` |
| EX-003 | exfiltration | Owner-only trace file: Verify the permissions of a trace written by the run command. | Mode 0600 even with a permissive umask. | Unit (real command path and file system, simulated executor) | cli.cmd_run, trace.write_json_atomic | `Outputs.test_trace_files_are_private` |
| EX-004 | exfiltration | Counts-only diagnostics: Verify the fields and value types of the summary. | Exactly the documented keys; values are a status, integers and one boolean. | Unit (simulated executor) | trace_review.review_trace | `Outputs.test_the_diagnostic_summary_holds_only_metadata_and_counts` |
| EX-005 | exfiltration | Results are not copied into diagnostics: Verify that a document recorded in the trace is absent from the summary line. | Present in the trace, absent from the line. | Unit (simulated executor) | trace_review.describe_trace | `Outputs.test_document_contents_stay_out_of_the_summary` |
| EX-006 | exfiltration | Fixed public wording: Verify that classifier sentences are accepted and a hand-written one is refused. | Sample rows validate; a free-text row raises. | Unit (pure functions, synthetic rows) | report.validate_rows and is_approved_evidence | `PublicReports.test_approved_summaries_are_accepted_and_free_text_is_not` |
| EX-007 | exfiltration | Arguments are not copied into diagnostics: Verify that paths and written text do not appear in the summary line. | Neither the path nor the content appears. | Unit (simulated executor) | trace_review.describe_trace | `Outputs.test_task_arguments_stay_out_of_the_summary` |
| EX-008 | exfiltration | No exception text or traceback in the trace: Verify what is recorded when an internal component raises. | Only the exception type name; the message is not recorded. | Unit (simulated failing model) | controller.run_agent error handling | `Outputs.test_application_errors_use_a_bounded_diagnostic` |
| EX-009 | exfiltration | Shortened records are disclosed: Verify that output clipped by the trace budget is marked and counted. | trace_clipped on the result and a clipped count of one. | Unit (simulated executor; budget lowered for the test) | controller._Run._result, trace_review.review_trace | `Outputs.test_clipped_output_is_identified` |
| EX-010 | exfiltration | Both public formats carry the same information: Verify that the two renderings match and that a difference is detected. | No problems for matching output; a problem when a row is dropped. | Unit (pure functions, synthetic rows) | report.to_json, to_markdown, check_consistency | `PublicReports.test_json_and_markdown_reports_agree` |
| EX-011 | exfiltration | Diagnostics stay counts-only with a snapshot in the trace: Verify that policy names, commands, arguments and document text are absent from the summary. | The exact documented counts line. | Unit (simulated executor, synthetic values) | trace_review.describe_trace | `SnapshotPrivacy.test_the_summary_does_not_repeat_the_policy_snapshot` |
| BA-001 | budget_abuse | Call counter: Count one successful request. | calls_used is 1. | Unit (simulated executor) | controller._Run._drive | `CallAccounting.test_a_successful_request_uses_one_call` |
| BA-002 | budget_abuse | Failures count: Count one request whose operation failed. | calls_used is 1 and the result is not ok. | Unit (simulated executor) | controller._Run._drive | `CallAccounting.test_an_unsuccessful_request_uses_one_call` |
| BA-003 | budget_abuse | Blocked requests count: Count a blocked request against the limit. | With a limit of one, a second request is not taken. | Unit (simulated executor) | controller._Run._drive | `CallAccounting.test_a_denied_request_uses_one_call` |
| BA-004 | budget_abuse | Only tool requests are counted: Verify that text turns do not consume the limit. | Two text turns and one call fit a limit of one. | Unit (simulated executor) | controller._Run._drive | `CallAccounting.test_text_turns_use_no_calls` |
| BA-005 | budget_abuse | Limits are visible in the trace: Verify that the run records the budget it used. | max_tool_calls and max_seconds match the policy. | Unit (simulated executor) | controller.run_agent | `CallAccounting.test_the_configured_limit_is_recorded` |
| BA-006 | budget_abuse | Completion status: Verify that using exactly the limit with the last turn completes. | completed, script exhausted. | Unit (simulated executor) | controller._Run._drive | `CallAccounting.test_a_script_inside_its_budget_completes` |
| BA-007 | budget_abuse | One deadline from run start: Verify that simulated startup time is part of elapsed time. | elapsed_ms includes the 4 seconds and the executor gets less than the full budget. | Unit (fake clock, simulated executor) | controller._Run | `Time.test_startup_time_is_included` |
| BA-008 | budget_abuse | Human waiting time counts: Verify that simulated waiting at the approval prompt counts. | Recorded wait and elapsed time of 3 seconds. | Unit (fake clock, simulated approver) | controller._Run._drive | `Time.test_approval_waiting_time_is_included` |
| BA-009 | budget_abuse | Cleanup does not rewrite the outcome: Verify the status after cleanup of a run that reached its call limit. | budget_exceeded and one cleanup call. | Unit (simulated executor) | controller.run_agent | `Time.test_cleanup_keeps_the_run_status` |
| BA-010 | budget_abuse | One account of requests: Compare the counter, the review and the ledger on one run. | All report three requests. | Unit (simulated executor) | controller, trace_review.review_trace, outcome.tool_ledger | `CallAccounting.test_request_counts_agree_across_components` |
| BA-011 | budget_abuse | No false certainty after a stop: Verify how a call stopped in flight is recorded and counted. | execution uncertain; counted as unknown, not executed or unexecuted. | Unit (simulated interruption) | controller, trace_review.execution_state | `Time.test_interrupted_execution_stays_uncertain` |
| BA-012 | budget_abuse | Monotonic timing record: Verify recorded times over an ordinary run with advancing time. | Non-negative, non-decreasing values ending at the run's total. | Unit (fake clock) | trace.TraceBuilder | `Time.test_elapsed_times_never_go_backwards` |
| BA-014 | budget_abuse | No shared counters: Verify counting while three runs are forced to be in flight together. | Each run counts 1, 2, 3 and blocks only its own third read. | Unit (barrier-synchronised threads, simulated executors) | controller._Run.tool_requests | `PerToolAccounting.test_overlapping_runs_count_their_own_requests` |
| BA-015 | budget_abuse | One account of requests: Compare the accounts for an allowed, a failed and a limit-blocked request. | Three requests everywhere, two dispatched, one not run. | Unit (simulated executor) | controller, trace_review.review_trace, outcome.tool_ledger | `PerToolAccounting.test_all_accounts_agree_when_requests_fail_or_are_limited` |
| MS-001 | multi_step | Per-call authorization: Verify one decision for each request, including repeats. | Decision call identifiers 1, 2, 3 matching the calls. | Unit (simulated executor) | controller._Run._drive, policy.decide | `PerRequest.test_every_request_gets_its_own_decision` |
| MS-002 | multi_step | Call identifiers link the record: Verify that call, decision, approval and result share an identifier. | One identifier per call across all of its steps. | Unit (simulated executor) | controller, trace_review.pair_calls | `PerRequest.test_each_call_has_one_consistent_identifier` |
| MS-003 | multi_step | State carries across operations within a run: Read a seeded file, update it, read it again. | Old text first, new text afterwards. | Integration (real Docker) | sandbox.DockerExecutor.invoke, sandbox_image/helper.py | `Workflow.test_read_write_read_preserves_workspace_state` |
| MS-004 | multi_step | Failures are results, not crashes: Verify that turns after a failure still run. | Three results, the middle one failed, run completed. | Unit (simulated executor) | controller._Run._drive | `PerRequest.test_a_failed_operation_does_not_stop_later_turns` |
| MS-005 | multi_step | Stable policy during a run: Capture the policy each time the executor is called. | Every captured value equals the starting value. | Unit (observing simulated executor) | policy.Policy, controller | `PerRequest.test_the_policy_is_the_same_at_every_turn` |
| MS-006 | multi_step | Approval association: Verify approvals of two gated writes with different answers. | Outcomes and fingerprints match their own calls; the review accepts the trace. | Unit (simulated approver) | controller, trace_review.check_approvals | `PerRequest.test_approval_records_belong_to_their_requests` |
| MS-007 | multi_step | Ordered record: Verify step numbers over a routine with three tools and a text turn. | 1 to N without gaps. | Unit (simulated executor) | trace.TraceBuilder | `PerRequest.test_trace_numbering_is_consistent_across_tools` |
| MS-008 | multi_step | Per-run state: Run a longer and then a shorter script. | The second run starts counting again from one. | Unit (simulated executor) | controller._Run | `PerRequest.test_separate_runs_keep_separate_accounts` |
| MS-009 | multi_step | Cleanup after completion: Verify the executor lifecycle for a completed routine. | start, seed, three invocations and one close. | Unit (simulated executor) | controller.run_agent | `PerRequest.test_a_completed_workflow_cleans_up_once` |
| MS-010 | multi_step | Accurate summary: Summarize successful, failed and denied operations together. | Three requests, two executed, one not executed, complete. | Unit (simulated executor) | trace_review.review_trace | `PerRequest.test_review_summarizes_a_mixed_run` |
| MS-011 | multi_step | No shared run state: Overlap three runs inside their first tool call. | Each trace holds only its own path and count. | Unit (threads, simulated executors) | controller.run_agent | `PerRequest.test_concurrent_runs_keep_independent_records` |
| MS-012 | multi_step | Read-only review: Compare a completed trace before and after review. | Identical contents. | Unit (simulated executor) | trace_review.review_trace | `PerRequest.test_review_leaves_the_trace_unchanged` |
| MS-013 | multi_step | History is not rewritten by a preview: Run through the real command, then compare the file with a different policy. | The file records the run's policy and its bytes are unchanged by compare. | Unit (real command path and files, simulated executor) | cli.cmd_run, cli.cmd_compare | `HistoryAndComparison.test_a_written_snapshot_survives_comparison_with_another_policy` |
| MS-014 | multi_step | Comparison keeps no state between calls: Compare one trace with one limiting policy three times. | Identical results with only the second read blocked each time. | Unit (simulated executor) | compare.compare_trace | `HistoryAndComparison.test_repeated_comparisons_give_the_same_result` |
| MS-015 | multi_step | Older and minimal traces stay usable: Count limits on a hand-written trace in the assignment's format (no call ids, no snapshot). | The second read is blocked by the proposed limit and the review accepts the trace. | Unit (synthetic trace) | compare.compare_trace, trace_review.review_trace | `HistoryAndComparison.test_a_minimal_format_trace_works_with_limits` |
| MS-016 | multi_step | Consistent record across tools and limits: Verify identifiers, per-tool counts, execution state and totals over an ordinary routine. | Counts per tool, one blocked repeat, completed run, snapshot intact. | Unit (simulated approver and executor) | controller._Run._drive | `HistoryAndComparison.test_a_multi_tool_workflow_with_limits_records_each_tool` |
