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

- **Deny by default:** Only tools in `tools.allowed` and executables in `tools.shell.allowed_commands` can run. `shell` rejects unquoted shell operators (`` |&;<>()` ``) and newlines, splits arguments with `shlex.split`, and executes the binary directly via `os.execv` (no `/bin/sh`).
- **Approvals:** Checked per call. Interactive approval requires TTY stdin and stderr; non-interactive or declined approvals do not execute the tool and the script continues.
- **Budgets:** `max_tool_calls` counts every tool call including blocked, denied, and failed calls; trailing text turns complete at exact limit while any further tool call stops with `budget_exceeded`. `max_seconds` starts before input parsing and covers startup, approval, and execution; on timeout the container is force-removed immediately (`docker rm --force`).
- **Limits & traces:** Task files (≤ 1 MiB) and policy files (≤ 64 KiB, no YAML aliases or duplicate keys) must be regular UTF-8 files. File tools and shell output are capped at 128 KiB per call (2 MiB aggregate trace text). Trace status is `completed`, `budget_exceeded`, `stopped`, or `error`.

## Verification and delivery

Run the same defensive checks used by [GitHub Actions](https://github.com/sovopr/agentbox/actions/workflows/verify.yml). The Docker checks require the worker image from `./setup.sh`.

```sh
./scripts/check.sh unit
./scripts/check.sh docker
```

Pushes to `main` and pull requests into `main` run lint and unit tests, followed by a fresh Ubuntu 24.04 worker build and offline Docker checks. The workflow saves an example CLI trace and its rendered review. Successful `main` runs also attach the tested Linux amd64 worker image, its source commit, and checksums. Part B results are tracked separately in the repository.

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
