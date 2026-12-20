# Architecture

The host process loads the task and policy and sets a monotonic deadline. The scripted model emits a text turn or a tool request. The runner counts requests as they arrive, evaluates the policy, handles any approval, and passes the validated request to the worker through stdin. Docker command-line options are assembled from runner constants and a unique sandbox name. The host records the result and atomically writes the trace to the caller’s output path.

```text
Scripted model → host runner → policy and approval → Docker worker
                    ↑                                  │
                    └──────── tool result ─────────────┘
                    │
                    └── trace
```

The model interface takes the previous tool result and returns the next turn. The scripted implementation ignores that result. A real provider adapter would keep the conversation and map provider responses to the same tool and text turns. It would need to honor the remaining deadline while waiting for a response.

# Isolation

Each run gets one uniquely named container with a private, 32 MiB tmpfs workspace. A run can share files across its own turns. Concurrent runs use separate containers and mounts even when the same relative filenames appear in their input.

The worker runs as UID and GID 10001 with a read-only root, dropped capabilities, no-new-privileges, Docker’s default confinement, and limits on processes, memory, CPU, and open files. The runner supplies no host bind mounts, devices, Docker socket, or inherited proxy settings. `--network none` gives each sandbox only its own loopback interface. The Docker daemon, host kernel, runner, and worker image are trusted.

File tools and fixtures use a common relative path rule. The worker walks each parent using directory descriptors and refuses symlinks. It opens only regular files for reads and replaces writes atomically within the resolved parent directory. Shell tools run in the workspace with the same container restrictions.

# Policy enforcement

The runner checks the tool allowlist, exact argument types, and either the workspace path format or the executable allowlist. Shell parsing rejects unquoted operators and produces one argument vector. The worker resolves the approved executable in image-owned directories and invokes it directly. An allowlisted interpreter has the permissions of the sandbox user, including the ability to process arbitrary code inside that boundary.

Approval is tied to a single validated request. Missing interaction, a negative answer, or expiry prevents dispatch. The trace records the decision, approval outcome when applicable, and the tool result. A failed or blocked call consumes budget and the next scripted turn can still run.

The host checks the monotonic deadline before each turn and before dispatch. It bounds subprocess output and waits, then force-removes the sandbox on exit, including after a timeout or operator interrupt. A timed keeper also stops the container if the host process is killed. Cleanup failure is recorded as a run error.

# Known weaknesses

Container isolation depends on the host kernel and Docker’s configuration. A process with access to the host Docker socket has privileges outside the agent threat model. Within a sandbox, code launched by an allowed tool can modify its own workspace and leave subprocesses running until sandbox teardown. The workspace limit and process limits bound an individual run. There is no global admission control for operators launching many concurrent runs.

Trace output is bounded and contains untrusted strings from the task and tools. An operator should treat them as text and handle the output as potentially sensitive. The trace has no durability guarantee if the runner is killed before writing it. A hard kill or Docker outage can leave a stopped container that needs operator cleanup.

# What I would do next

1. Add admission control and a janitor for expired containers. Exercise daemon outages and host restarts before allowing arbitrary concurrent workloads.
2. Persist events as they occur so operators retain evidence when a run stops abruptly.
3. Test a stronger isolation backend for production multi-tenancy and compare its overhead against the Docker backend.
