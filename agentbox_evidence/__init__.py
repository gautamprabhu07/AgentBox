"""Local evidence collection helpers for later Part B scoring.

Deliberately separate from `agentbox_core`: nothing here is imported by `./agentbox run`, so ordinary runs pay no
cost and the runtime stays free of sockets and extra file scanning. These observers watch the machine; they never
look at the policy decision or the exit code to decide an outcome.
"""
