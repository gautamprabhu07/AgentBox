"""AgentBox control plane: policy, controller, scripted model and trace.

Phase 1 contains no sandbox backend. Tool execution goes through the
`Executor` interface in `executor.py`; production wiring only has the
fail-closed `UnavailableExecutor`.
"""
