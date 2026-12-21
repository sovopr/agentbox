"""AgentBox host runner and sandbox worker."""

# Reading order for a tool call:
# cli.py loads host inputs, runtime.py checks and traces the request,
# sandbox.py starts the isolated process, and worker.py performs the tool.
