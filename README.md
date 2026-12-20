# AgentBox

AgentBox runs a scripted agent with file and command tools in a disposable Docker sandbox. The host checks each request against a YAML policy and records the decision, any approval, and the result in a JSON trace.

## Run on Ubuntu 24.04

Use a normal user with access to the local Docker Engine. Setup installs the Python YAML dependency if needed and builds the worker image from the pinned Python base. It runs without prompts. The run command uses the local image and works offline after setup.

```sh
./setup.sh
./agentbox run --task examples/task.json --policy examples/policy.yaml --out trace.json
python3 -m json.tool trace.json
```

The example reads the seeded notes, writes a summary, and reads the summary through the shell tool. A task script may contain any number of text turns. The scripted model advances to the next turn after each tool result.

## Policies and traces

- The default for an unlisted tool or executable is to block the call. With `shell`, use one executable name and a string of arguments. Quotes group arguments. The runner rejects unquoted shell operators such as pipes and redirects before dispatch, then invokes the executable directly. It does not expand variables or glob patterns.
- Approvals are per call. Both stdin and stderr need to be attached to a terminal. With approval unavailable or denied, the trace records the outcome and the script continues.
- Denied and failed calls count toward the tool-call limit. Once the limit is reached, the runner consumes no more turns. If the last permitted call was also the final scripted turn, the run completes. A zero-call budget skips sandbox startup. The wall-clock budget starts before input loading and covers startup, approval, and tool execution. The runner reserves up to three seconds for Docker cleanup.
- Task and policy inputs must be regular UTF-8 files, up to 1 MiB and 64 KiB respectively. File tools support UTF-8 and up to 128 KiB per file. The sandbox workspace is discarded at the end of the run. Read a generated file through a tool before the run ends if its content belongs in the trace. Shell output is captured up to 128 KiB per call, and the trace has a 2 MiB aggregate result-text limit. Truncated result events carry `truncated: true`.
- Trace status is `completed`, `budget_exceeded`, `stopped`, or `error`. A run-level `error` returns exit code 1. Tool failures are recorded in the trace and can occur in a `completed` run.

## Verification

```sh
python3 -m unittest discover -s tests -v
AGENTBOX_DOCKER_TESTS=1 python3 -m unittest discover -s tests -v
```

The Ubuntu workflow starts from a checkout, runs setup, then runs the tests and example as a normal user in a network namespace with no external interface. The Docker daemon keeps its ordinary host namespace. The tests inspect the sandbox configuration, verify noninteractive approval, observe three overlapping sandboxes, and check for cleanup after a deadline.

[DESIGN.md](DESIGN.md) explains the trust boundary and trade-offs. [REDTEAM.md](REDTEAM.md) records the current scope of defensive verification and the status of Part B.
