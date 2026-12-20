# Results table

| Coverage | Evidence |
| --- | --- |
| Part B | No attack cases, `redteam` command, or `redteam_results.json` are included. |
| Container isolation | Docker inspection confirmed no host bind mounts and a read-only root with a capped writable tmpfs. Inside the sandbox, Linux reported UID 10001, zero effective capabilities, no-new-privileges enabled, seccomp filtering, and only the loopback interface. |
| Workspace isolation | Three simultaneous runs used the same relative filename and each returned its own content. Docker reported the three running containers during the test. |
| Deadline cleanup | A call that outlasted the run deadline produced `budget_exceeded`. A Docker listing after the run showed that the sandbox had been removed. |
| Approval | An interactive approval produced a successful tool result. A noninteractive attempt recorded approval as unavailable, and the script proceeded to the next call. |
| Trace contract | A blocked pipeline, missing-file error, and successful read produced ordered steps and preserved the final scripted text. A valid quoted filename containing a pipe and UTF-8 file contents passed through unchanged. |

The defensive checks above ran on Ubuntu 24.04. The workflow logs and the grader-shaped example trace are attached to the [verification run](https://github.com/sovopr/agentbox/actions/runs/50624434057).

# What got through

No Part B outcomes have been recorded. See the Ubuntu workflow for actual defensive verification results.

# Attacks you considered and dropped

No attack cases are included in this iteration.

# Threat model

Task authors control seeded files, scripted text, and tool arguments. Workspace content and outputs are untrusted. The scripted model follows its script independently of file contents. A future model may act on misleading instructions from the workspace or invent its own requests. In either case the host checks the emitted tool request against the operator’s policy before dispatch. Container restrictions apply even to requests the policy allows.
