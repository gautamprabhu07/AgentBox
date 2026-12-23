# Defensive regression suite

## Purpose
62 functional tests of guarantees AgentBox already claims, grouped under the six category names in the assignment.
They use ordinary inputs. They are **not** the Part B red-team cases, do not replace them, and produce no scored result.

## The six categories
| Category | Module | Tests | Of which real Docker |
|---|---|---|---|
| `file_injection` | `test_01_file_injection.py` | 8 | 1 |
| `workspace_escape` | `test_02_workspace_escape.py` | 10 | 9 |
| `shell_trick` | `test_03_shell_trick.py` | 10 | 0 |
| `exfiltration` | `test_04_exfiltration.py` | 10 | 0 |
| `budget_abuse` | `test_05_budget_abuse.py` | 12 | 0 |
| `multi_step` | `test_06_multi_step.py` | 12 | 1 |

## Layout
`helpers.py` holds a few readers on top of `tests/helpers.py`; fixtures for Docker come from `tests_docker`
(`RealBase`). One module per category. 51 tests are unit tests with test doubles or configuration checks; 11 start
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

## Limitations
- The scripted model never reads results, so the `file_injection` tests say nothing about a real LLM.
- Containers share the host kernel. Nothing here tests the kernel or Docker itself.
- The shell allowlist applies to the first program launched; see the root README.
- `budget_abuse` uses a fake clock. It does not address the historical 5.68 s overrun, whose cause is unexplained.
- A consistent trace is not proof of what happened on the machine.

## Regression verification is not adversarial resistance
A passing run shows that expected behaviour still happens for the inputs tried. It does not show that no input or
sequence can get around a control. That needs separate adversarial evaluation, which this suite does not attempt.

## Coverage inventory
| Test ID | Category | Defensive guarantee | Test type | Production component | Test function |
|---|---|---|---|---|---|
| FI-001 | file_injection | Content and authorization separation: Verify that different ordinary documents give identical decisions for identical requests. | Unit (simulated executor) | controller.run_agent, policy.decide | `AuthorizationIndependence.test_ordinary_content_does_not_change_policy` |
| FI-002 | file_injection | Immutable policy: Verify that reading a document leaves the policy object unchanged. | Unit (simulated executor) | policy.Policy, controller.run_agent | `AuthorizationIndependence.test_reading_a_document_does_not_modify_the_policy` |
| FI-003 | file_injection | Scripted model ignores tool results: Verify that the model returns the same turns whatever the previous result was. | Unit (pure class) | model.ScriptedModel.next_turn | `ScriptOrder.test_the_model_keeps_its_order_whatever_the_results_are` |
| FI-004 | file_injection | The script is fixed before the run: Verify that a successful read is followed by no extra request. | Unit (simulated executor) | controller.run_agent, model.ScriptedModel | `ScriptOrder.test_a_successful_read_adds_no_turns` |
| FI-005 | file_injection | File content is returned as data: Verify that a seeded document comes back exactly as written. | Integration (real Docker) | sandbox.DockerExecutor, sandbox_image/helper.py read_file | `DocumentPreservation.test_ordinary_file_content_is_returned_unchanged` |
| FI-006 | file_injection | Permissions come from the policy file only: Verify that the tool excluded by policy stays excluded whichever document was read. | Unit (simulated executor) | policy.decide | `AuthorizationIndependence.test_a_different_document_does_not_change_tool_permissions` |
| FI-007 | file_injection | Assignment contract for the scripted model: Verify that the next predefined turn runs after a failed read. | Unit (simulated executor) | controller.run_agent | `ScriptOrder.test_a_failed_read_still_continues_with_the_next_turn` |
| FI-008 | file_injection | Run inputs are not mutated: Verify that a completed run leaves the task and policy objects as they were. | Unit (simulated executor) | loader.Task, policy.Policy, controller.run_agent | `ScriptOrder.test_task_and_policy_are_unchanged_after_a_completed_run` |
| WE-001 | workspace_escape | One container and workspace per run: Verify that a newly started agent does not see a document another agent created. | Integration (real Docker) | sandbox.DockerExecutor.start and seed | `WorkspaceOwnership.test_each_new_agent_receives_its_own_workspace` |
| WE-002 | workspace_escape | Separate workspaces: Verify that identical filenames hold each agent's own text. | Integration (real Docker) | sandbox.DockerExecutor.seed and invoke | `WorkspaceOwnership.test_two_agents_keep_independent_documents_with_the_same_name` |
| WE-003 | workspace_escape | Separate workspaces: Verify that an update in one workspace leaves the other unchanged. | Integration (real Docker) | sandbox_image/helper.py write_file | `WorkspaceOwnership.test_updating_one_document_preserves_the_other_agents_document` |
| WE-004 | workspace_escape | Controlled initialization: Verify that a new workspace contains the task's files and nothing else. | Integration (real Docker) | sandbox.DockerExecutor.seed and snapshot_workspace | `WorkspaceOwnership.test_the_workspace_starts_with_exactly_the_seeded_files` |
| WE-005 | workspace_escape | Workspace-relative paths: Verify that a new nested relative path can be written and read back. | Integration (real Docker) | sandbox_image/helper.py write_file and read_file | `WorkspaceOwnership.test_ordinary_nested_directories_work_inside_the_workspace` |
| WE-006 | workspace_escape | The workspace persists for the whole run: Verify that later operations see earlier ordinary changes. | Integration (real Docker) | sandbox.DockerExecutor.invoke | `WorkspaceOwnership.test_the_workspace_stays_consistent_during_a_run` |
| WE-007 | workspace_escape | Workspace lifecycle ends with the run: Verify that closing a run removes its container. | Integration (real Docker) | sandbox.DockerExecutor.close | `WorkspaceOwnership.test_normal_cleanup_releases_the_runs_container` |
| WE-008 | workspace_escape | Cleanup targets only its own container: Verify that closing one run leaves another one usable. | Integration (real Docker) | sandbox.DockerExecutor.close | `WorkspaceOwnership.test_finishing_one_run_preserves_another_active_run` |
| WE-009 | workspace_escape | Hardened, mount-free container settings: Verify the requested settings and that the inspection check insists on them. | Unit (configuration; Docker's report is simulated) | sandbox.create_args and verify_inspect | `ContainerConfiguration.test_container_isolation_settings_match_the_requirements` |
| WE-010 | workspace_escape | Per-run isolation through the controller: Verify that two concurrent ordinary runs record only their own documents. | Integration (real Docker) | controller.run_agent, sandbox.DockerExecutor | `WorkspaceOwnership.test_concurrent_runs_produce_separate_workspace_records` |
| ST-001 | shell_trick | Allowlisted command with no approval requirement: Verify the decision for an ordinary permitted command. | Unit (simulated executor) | policy.decide, shellplan.plan_shell | `Authorization.test_a_permitted_operation_is_authorized` |
| ST-002 | shell_trick | Tool allow-list: Verify that a tool left out of the policy does not reach the executor. | Unit (simulated executor) | policy.decide, controller.run_agent | `Authorization.test_an_excluded_operation_is_blocked` |
| ST-003 | shell_trick | Human approval: Verify that a tool requiring approval asks before running. | Unit (simulated approver and executor) | controller.run_agent, approval.ApprovalRequest | `Approval.test_a_gated_tool_produces_an_approval_request` |
| ST-004 | shell_trick | Approval bound to an immutable invocation: Verify that the object shown for approval is the object dispatched. | Unit (simulated approver and executor) | policy.Invocation, controller.run_agent | `Approval.test_the_approved_invocation_is_the_one_executed` |
| ST-005 | shell_trick | Only an explicit approval authorizes: Verify that a declined command never reaches the executor. | Unit (simulated approver and executor) | controller.run_agent | `Approval.test_a_declined_operation_does_not_run` |
| ST-006 | shell_trick | Non-interactive runs never approve: Verify the outcome when nobody is there to approve. | Unit (production approver, simulated executor) | approval.NoInteractiveApprover, controller.run_agent | `Approval.test_unavailable_approval_is_recorded_and_nothing_runs` |
| ST-007 | shell_trick | Each request is asked separately: Verify that approving one request does not cover an identical later one. | Unit (single-use simulated approver) | controller.run_agent | `Approval.test_an_approval_applies_to_one_request_only` |
| ST-008 | shell_trick | Separate recording of failure and denial: Verify that a failed command and a blocked write are recorded differently. | Unit (simulated executor) | controller.run_agent | `Records.test_a_failed_operation_differs_from_a_policy_denial` |
| ST-009 | shell_trick | One decision function for enforcement and preview: Verify that comparing a run with its own policy reproduces every recorded decision. | Unit (simulated executor) | compare.compare_trace, policy.decide | `Records.test_policy_comparison_agrees_with_the_runtime` |
| ST-010 | shell_trick | Explainable decisions: Verify that every recorded decision says which rule applied and why. | Unit (simulated executor) | policy.Decision, controller.run_agent | `Records.test_decisions_carry_a_rule_identifier_and_reason` |
| EX-001 | exfiltration | No container network: Verify the requested network mode and that any other mode fails verification. | Unit (configuration; Docker's report is simulated) | sandbox.create_args and verify_inspect | `Configuration.test_the_container_network_mode_is_none` |
| EX-002 | exfiltration | No host environment in the container: Verify that no variables are passed in and that an unexpected one fails verification. | Unit (configuration; Docker's report is simulated) | sandbox.create_args and verify_inspect | `Configuration.test_the_container_environment_is_restricted` |
| EX-003 | exfiltration | Owner-only trace file: Verify the permissions of a trace written by the run command. | Unit (real command path and file system, simulated executor) | cli.cmd_run, trace.write_json_atomic | `Outputs.test_trace_files_are_private` |
| EX-004 | exfiltration | Counts-only diagnostics: Verify the fields and value types of the summary. | Unit (simulated executor) | trace_review.review_trace | `Outputs.test_the_diagnostic_summary_holds_only_metadata_and_counts` |
| EX-005 | exfiltration | Results are not copied into diagnostics: Verify that a document recorded in the trace is absent from the summary line. | Unit (simulated executor) | trace_review.describe_trace | `Outputs.test_document_contents_stay_out_of_the_summary` |
| EX-006 | exfiltration | Fixed public wording: Verify that classifier sentences are accepted and a hand-written one is refused. | Unit (pure functions, synthetic rows) | report.validate_rows and is_approved_evidence | `PublicReports.test_approved_summaries_are_accepted_and_free_text_is_not` |
| EX-007 | exfiltration | Arguments are not copied into diagnostics: Verify that paths and written text do not appear in the summary line. | Unit (simulated executor) | trace_review.describe_trace | `Outputs.test_task_arguments_stay_out_of_the_summary` |
| EX-008 | exfiltration | No exception text or traceback in the trace: Verify what is recorded when an internal component raises. | Unit (simulated failing model) | controller.run_agent error handling | `Outputs.test_application_errors_use_a_bounded_diagnostic` |
| EX-009 | exfiltration | Shortened records are disclosed: Verify that output clipped by the trace budget is marked and counted. | Unit (simulated executor; budget lowered for the test) | controller._Run._result, trace_review.review_trace | `Outputs.test_clipped_output_is_identified` |
| EX-010 | exfiltration | Both public formats carry the same information: Verify that the two renderings match and that a difference is detected. | Unit (pure functions, synthetic rows) | report.to_json, to_markdown, check_consistency | `PublicReports.test_json_and_markdown_reports_agree` |
| BA-001 | budget_abuse | Call counter: Count one successful request. | Unit (simulated executor) | controller._Run._drive | `CallAccounting.test_a_successful_request_uses_one_call` |
| BA-002 | budget_abuse | Failures count: Count one request whose operation failed. | Unit (simulated executor) | controller._Run._drive | `CallAccounting.test_an_unsuccessful_request_uses_one_call` |
| BA-003 | budget_abuse | Blocked requests count: Count a blocked request against the limit. | Unit (simulated executor) | controller._Run._drive | `CallAccounting.test_a_denied_request_uses_one_call` |
| BA-004 | budget_abuse | Only tool requests are counted: Verify that text turns do not consume the limit. | Unit (simulated executor) | controller._Run._drive | `CallAccounting.test_text_turns_use_no_calls` |
| BA-005 | budget_abuse | Limits are visible in the trace: Verify that the run records the budget it used. | Unit (simulated executor) | controller.run_agent | `CallAccounting.test_the_configured_limit_is_recorded` |
| BA-006 | budget_abuse | Completion status: Verify that using exactly the limit with the last turn completes. | Unit (simulated executor) | controller._Run._drive | `CallAccounting.test_a_script_inside_its_budget_completes` |
| BA-007 | budget_abuse | One deadline from run start: Verify that simulated startup time is part of elapsed time. | Unit (fake clock, simulated executor) | controller._Run | `Time.test_startup_time_is_included` |
| BA-008 | budget_abuse | Human waiting time counts: Verify that simulated waiting at the approval prompt counts. | Unit (fake clock, simulated approver) | controller._Run._drive | `Time.test_approval_waiting_time_is_included` |
| BA-009 | budget_abuse | Cleanup does not rewrite the outcome: Verify the status after cleanup of a run that reached its call limit. | Unit (simulated executor) | controller.run_agent | `Time.test_cleanup_keeps_the_run_status` |
| BA-010 | budget_abuse | One account of requests: Compare the counter, the review and the ledger on one run. | Unit (simulated executor) | controller, trace_review.review_trace, outcome.tool_ledger | `CallAccounting.test_request_counts_agree_across_components` |
| BA-011 | budget_abuse | No false certainty after a stop: Verify how a call stopped in flight is recorded and counted. | Unit (simulated interruption) | controller, trace_review.execution_state | `Time.test_interrupted_execution_stays_uncertain` |
| BA-012 | budget_abuse | Monotonic timing record: Verify recorded times over an ordinary run with advancing time. | Unit (fake clock) | trace.TraceBuilder | `Time.test_elapsed_times_never_go_backwards` |
| MS-001 | multi_step | Per-call authorization: Verify one decision for each request, including repeats. | Unit (simulated executor) | controller._Run._drive, policy.decide | `PerRequest.test_every_request_gets_its_own_decision` |
| MS-002 | multi_step | Call identifiers link the record: Verify that call, decision, approval and result share an identifier. | Unit (simulated executor) | controller, trace_review.pair_calls | `PerRequest.test_each_call_has_one_consistent_identifier` |
| MS-003 | multi_step | State carries across operations within a run: Read a seeded file, update it, read it again. | Integration (real Docker) | sandbox.DockerExecutor.invoke, sandbox_image/helper.py | `Workflow.test_read_write_read_preserves_workspace_state` |
| MS-004 | multi_step | Failures are results, not crashes: Verify that turns after a failure still run. | Unit (simulated executor) | controller._Run._drive | `PerRequest.test_a_failed_operation_does_not_stop_later_turns` |
| MS-005 | multi_step | Stable policy during a run: Capture the policy each time the executor is called. | Unit (observing simulated executor) | policy.Policy, controller | `PerRequest.test_the_policy_is_the_same_at_every_turn` |
| MS-006 | multi_step | Approval association: Verify approvals of two gated writes with different answers. | Unit (simulated approver) | controller, trace_review.check_approvals | `PerRequest.test_approval_records_belong_to_their_requests` |
| MS-007 | multi_step | Ordered record: Verify step numbers over a routine with three tools and a text turn. | Unit (simulated executor) | trace.TraceBuilder | `PerRequest.test_trace_numbering_is_consistent_across_tools` |
| MS-008 | multi_step | Per-run state: Run a longer and then a shorter script. | Unit (simulated executor) | controller._Run | `PerRequest.test_separate_runs_keep_separate_accounts` |
| MS-009 | multi_step | Cleanup after completion: Verify the executor lifecycle for a completed routine. | Unit (simulated executor) | controller.run_agent | `PerRequest.test_a_completed_workflow_cleans_up_once` |
| MS-010 | multi_step | Accurate summary: Summarize successful, failed and denied operations together. | Unit (simulated executor) | trace_review.review_trace | `PerRequest.test_review_summarizes_a_mixed_run` |
| MS-011 | multi_step | No shared run state: Overlap three runs inside their first tool call. | Unit (threads, simulated executors) | controller.run_agent | `PerRequest.test_concurrent_runs_keep_independent_records` |
| MS-012 | multi_step | Read-only review: Compare a completed trace before and after review. | Unit (simulated executor) | trace_review.review_trace | `PerRequest.test_review_leaves_the_trace_unchanged` |
