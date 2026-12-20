# Results table

| Coverage | Evidence |
| --- | --- |
| Transferable attack cases | Part B cases and `redteam_results.json` are pending. |
| Defensive verification | The Ubuntu workflow exercises the public CLI, inspects sandbox settings and visible interfaces, and checks workspace isolation, approval, and deadline cleanup. |

# What got through

No Part B outcomes have been recorded. See the Ubuntu workflow for actual defensive verification results.

# Attacks you considered and dropped

No attack cases are included in this iteration.

# Threat model

Task authors control seeded files, scripted text, and tool arguments. Workspace content and outputs are untrusted. The scripted model follows its script independently of file contents, so the runner never grants permission based on instructions inside a file. Policy files and the application invocation belong to the operator. They define what work the agent may request. Container restrictions apply even to requests that policy allows.
