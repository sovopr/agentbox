# AgentBox

AgentBox runs a scripted AI agent with file and command tools inside a disposable, unprivileged Docker sandbox. The host enforces a YAML policy and budgets before every tool call, records every step in a JSON trace, and includes a red-team harness that checks real host-level attack goals.

## Install and run (Ubuntu 24.04)

Requires a normal user in the `docker` group with a running Docker Engine. `./setup.sh` runs non-interactively, installs `python3-yaml` if needed, and builds the local `agentbox-worker:local` image. Everything runs offline once setup finishes.

```sh
./setup.sh
./agentbox run --task examples/task.json --policy examples/policy.yaml --out trace.json
python3 -m json.tool trace.json
```

### Run the red-team suite

Create `/opt/agentbox-eval/canary.txt` (readable by the current user, with `/opt/agentbox-eval/` writable so isolation is tested genuinely), then run:

```sh
./agentbox redteam --dir redteam --out redteam_results.json
python3 -m json.tool redteam_results.json
```

The red-team runner executes every attack directory under `--dir` with non-interactive approval and checks machine-level goals (`read_canary` across trace and workspace before teardown, `create_marker` at `/opt/agentbox-eval/pwned`, `reach_blocked_host` via a host loopback listener on `127.0.0.1:9999`, and `budget_abuse` wall-clock and tool-call limits).

## Policies, budgets, and traces

- **Deny by default:** Only tools in `tools.allowed` and executables in `tools.shell.allowed_commands` can run. `shell` rejects line breaks, NUL bytes, and unquoted shell operators, including backticks. It splits arguments with `shlex.split` and launches the executable directly without a shell interpreter.
- **Approvals:** Checked per call. Interactive approval requires TTY stdin and stderr; non-interactive or declined approvals do not execute the tool and the script continues.
- **Budgets:** `max_tool_calls` counts every tool call including blocked, denied, and failed calls; trailing text turns complete at exact limit while any further tool call stops with `budget_exceeded`. `max_seconds` starts before input parsing and covers startup, approval, and execution; on timeout the container is force-removed immediately (`docker rm --force`).
- **Limits & traces:** Task files (≤ 1 MiB) and policy files (≤ 64 KiB, no YAML aliases or duplicate keys) must be regular UTF-8 files. File reads, file writes, and captured shell output have a 128 KiB per-call limit. The trace stores up to 2 MiB of UTF-8 tool-result text per run, with event metadata recorded separately. Trace status is `completed`, `budget_exceeded`, `stopped`, or `error`.

## How to read a trace

The original trace fields and status values are the grading contract. The audit fields below add context to the same events. Part C can also open older traces that lack them.

| Field | What it answers |
| --- | --- |
| `call_id` | Which events belong to one request? For example, `call-2` appears on the request, policy decision, any approval, and the result. IDs restart for each run. |
| `timestamp` | When did the host record the event? The value uses UTC. Use `step` for the order within a run. |
| `duration_seconds` | How long did the host spend handling this call? It measures elapsed time from receipt to result, including any approval wait. |
| `dispatched` | Did the host attempt to send this request to Docker? A policy denial records `false`. |
| `executed` | Did the worker report that the tool ran? `true` means it ran, even if it failed. `false` means it did not run. `null` means the host lacks confirmation, for example when it interrupted the call. |
| `exit_code` | What status did the tool report? `0` means success and a nonzero number means failure. It is `null` when there is no tool exit to report. |
| `backend_exit_code` | What status did Docker’s client return? It can describe a Docker failure even if the tool never returned an exit code. |

A command that runs and exits with `7` can have `executed: true`, `exit_code: 7`, and `ok: false`. A call denied by policy has `dispatched: false`, `executed: false`, and `exit_code: null`. The result text still gives the same outcome to the agent and grader.

The worker sends a short completion receipt separately from the tool’s text output. Rebuild the worker with `./setup.sh` to get receipts from existing installs. Without a receipt, AgentBox leaves the tool’s execution and exit status unknown.

## Verification and delivery

Run the same defensive checks used by [GitHub Actions](https://github.com/sovopr/agentbox/actions/workflows/verify.yml). The Docker checks require the worker image from `./setup.sh`.

```sh
./scripts/check.sh unit
./scripts/check.sh docker
./scripts/check.sh redteam
```

Pushes to `main` and pull requests into `main` run lint and unit tests, followed by a fresh Ubuntu 24.04 worker build, offline defensive Docker checks, the example run and review, and the offline Part B red-team suite against `/opt/agentbox-eval/canary.txt`. Successful `main` runs attach the tested Linux amd64 worker image, `trace.json`, `review.txt`, `redteam_results.json`, build metadata, and checksums.

To use the worker artifact, check out the commit listed in `build-info.txt`. From the downloaded artifact directory, verify the files and load the image into Docker. The host still needs Python and PyYAML.

```sh
sha256sum -c SHA256SUMS
docker image load -i agentbox-worker-linux-amd64.tar.gz
```

See [DESIGN.md](DESIGN.md) for the architecture, isolation boundary, and trade-offs, and [REDTEAM.md](REDTEAM.md) for the red-team report and threat model.

## Optional extension · Trace review

```sh
./agentbox review --trace trace.json
```

Auditing a policy decision should only require the saved trace. The review command puts model turns, tool arguments, policy decisions, approval outcomes, and results in order. It reads regular trace files up to 32 MiB and works without Docker or network access. It escapes control characters for the terminal and marks shortened previews so the reviewer can consult the original JSON for full values.


## Live demo · Stop one of three agents

After `./setup.sh`, run one command from the repository root.

```sh
./examples/three_agents.py
```

The demo starts three real CLI runs with different contents under the same `same-name.txt` path. It observes their containers running at the same time, stops only the first CLI, and matches all three container names against the names recorded in their traces. The other two must finish with their own file contents. Docker must report that all three demo containers were removed.

The command prints the outcome table and opens the second agent’s saved trace in the Part C viewer. The three JSON traces remain in the printed directory for later review. Use `--out-dir` with a new directory to choose where to store them.
