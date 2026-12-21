# Architecture

The host CLI loads and validates `policy.yaml` and `task.json`, captures a monotonic deadline, and drives the agent loop in `agentbox_runtime/runtime.py`. The scripted model emits either a text turn or a tool request. For each tool request, the host enforces budgets, evaluates the policy, prompts for human approval if required, and dispatches only validated requests as JSON over stdin to a disposable Docker worker (`agentbox_runtime/worker.py`). Docker CLI flags come exclusively from host constants and a unique container name; untrusted tool arguments never appear on the `docker` command line. On completion, timeout, or interrupt, the host force-removes the container and atomically writes `trace.json`.

```text
Scripted model ──▶ host runner ──▶ policy & budget ──▶ approval ──▶ Docker worker
                      ▲                                                   │
                      └────────────────── tool result ────────────────────┘
                      │
                      ▼
                  trace.json   (redteam verifier also inspects host state & workspace)
```

`ScriptedModel` exposes `has_turns()` and `next_turn(previous_result)` while ignoring `previous_result`. Plugging in a real LLM requires only swapping in a provider adapter implementing that same interface: it maintains message history, maps provider tool-call and assistant-text outputs into the same turn objects, and passes `remaining(deadline)` as its HTTP timeout so model latency stays inside `max_seconds`.

The `redteam` subcommand (`agentbox_runtime/redteam.py`) reuses the same runner with non-interactive approval and machine-level verifiers: a host loopback TCP listener (with `NetworkMode` fallback if an external listener already holds port 9999), host marker checks, wall-clock/tool-call accounting, and a pre-teardown workspace stream scan performed on the host so canary secrets never enter the container.

Trace events retain the grader’s original fields. A per-run call ID links the request, policy decision, approval when required, and result. The host adds a UTC timestamp to each event and measures each call’s elapsed time with the monotonic clock. The worker reports whether the tool ran and its exit code separately from Docker’s status. An interruption without a receipt leaves the tool outcome unknown. The read-only viewer shows these fields alongside the result.

# Isolation

Each run gets a uniquely named container (`agentbox-<uuid>`) with a private 32 MiB `noexec` tmpfs mounted at `/workspace`. Concurrent runs never share containers, filesystems, or mounts, even when they seed identical relative filenames.

Containers start with `--network none`, `--read-only`, `--init`, `--user 10001:10001`, `--workdir /workspace`, `--cap-drop ALL`, `--security-opt no-new-privileges=true`, `--ipc none`, `--pids-limit 48`, `--cpus 1`, `--memory 256m`, `--memory-swap 256m`, `--ulimit nofile=256:256`, `--log-driver none`, no host bind mounts, no devices, no Docker socket, and cleared proxy variables. Inside the container, `worker.py` runs via `/usr/local/bin/python3 -B -E -s` (disabling bytecode writes, Python env vars, and user site-packages).

Crucially, `read_file` and `write_file` run **inside** the container rather than on the host over a bind mount. Both fixtures and file tools share `workspace_parts()` (`paths.py`), rejecting absolute paths, NUL bytes, `..`, and directory spellings. `worker.py` traverses every parent component with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`, opens reads with `O_NOFOLLOW | O_NONBLOCK` verifying `S_ISREG`, and commits writes atomically with `O_CREAT | O_EXCL | O_NOFOLLOW` plus `os.replace(..., src_dir_fd=parent, dst_dir_fd=parent)`. The shell tool launches the executable directly, with empty stdin and combined output. The worker waits to report its exit code.

# Policy enforcement

Input loading enforces size caps (64 KiB policy, 1 MiB task), regular-file checks (`O_NONBLOCK` + `S_ISREG`), unique keys, finite JSON numbers, and rejects YAML aliases and oversized node trees before agent execution begins.

Every tool call is evaluated in host code before dispatch:

- **Allowlist & schema:** Tool name must be in `tools.allowed`; arguments must match the exact tool schema with string values.
- **Paths & shell parsing:** File tools must pass `workspace_parts()`. `shell` rejects newlines/NULs and unquoted shell operators (`` |&;<>()` ``), tokenizes with `shlex.split`, checks `argv[0]` against `tools.shell.allowed_commands`, and executes the binary directly from `/usr/local/bin:/usr/bin:/bin` with no shell interpreter.
- **Approval:** Checked per validated request. If stdin or stderr is not a TTY, or the human declines/times out, the tool is not executed and the script continues.
- **Budgets:** `max_tool_calls` counts every tool call including blocked, denied, and failed calls; trailing text turns still complete at exact budget while any further tool call stops with `budget_exceeded`. `max_seconds` runs from CLI start across parsing, container startup, approval, and execution. On deadline expiry, the host kills `docker exec` immediately (`SIGKILL`) and calls `docker rm --force` (avoiding `docker stop`'s 10-second `SIGTERM` grace period). A timed container keeper (`/bin/sleep`) also bounds lifetime if the host process is killed.

# Known weaknesses

- Container isolation trusts the host Linux kernel and Docker daemon; any kernel vulnerability or host-side Docker socket exposure falls outside this boundary.
- Allowlisting an interpreter (`python3`) or `ln` permits arbitrary actions inside the container's `/workspace` and PID namespace. Background subprocesses that close stdout/stderr can persist until run end (bounded by `max_seconds`, `--pids-limit 48`, CPU/memory caps, and `docker rm --force`).
- Rejecting unquoted shell operators and bypassing `/bin/sh` blocks legitimate shell pipelines, globs, and redirects in exchange for strong resistance against shell-injection attacks.
- There is no global concurrency limiter if an operator spawns hundreds of simultaneous `./agentbox run` processes, and traces are written atomically at run end rather than streamed incrementally, so a `SIGKILL` to the host runner loses in-flight trace steps.
- If an external process already holds host `127.0.0.1:9999` during `./agentbox redteam`, the verifier cannot inspect that external listener's private log and relies on confirming container `NetworkMode=none`.

# What I would do next

1. **Stream durable trace events** (JSONL append + fsync per step, finalized into `trace.json`) so hard kills or daemon outages never lose forensic evidence.
2. **Add a host admission controller and orphan container janitor** to cap concurrent sandboxes and clean up containers labeled `io.agentbox.sandbox=true` after host crashes.
3. **Evaluate microVM/gVisor runtimes** (`runsc` or Firecracker) behind the existing `DockerSandbox` abstraction to reduce host kernel attack surface for multi-tenant workloads.
4. **Plug in a real LLM adapter and interactive run replay/audit tooling** once the Day-3 requirement is integrated.
