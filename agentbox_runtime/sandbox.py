"""Docker boundary. Tool data travels over stdin, never as Docker options."""

import json
import os
import selectors
import subprocess
import tempfile
import time
from dataclasses import dataclass
from uuid import uuid4

from .tool_status import ToolStatus, split_tool_status

# setup.sh builds this local image before the runner is used offline.
IMAGE = "agentbox-worker:local"
# This private, size-limited filesystem is writable by the worker's UID and GID.
# nosuid, nodev, and noexec restrict special bits, device access, and direct execution on the mount.
WORKSPACE_MOUNT = "/workspace:rw,nosuid,nodev,noexec,size=32m,uid=10001,gid=10001,mode=0700"
OUTPUT_LIMIT = 128 * 1024
# Give the host a separate bounded window to remove a sandbox after its run expires.
CLEANUP_SECONDS = 3
PROXY_KEYS = ("http_proxy", "https_proxy", "ftp_proxy", "all_proxy", "no_proxy")


@dataclass(frozen=True)
class CommandResult:
    # This is Docker's own return code. The worker receipt holds the tool's exit code.
    code: int
    output: str
    truncated: bool
    tool_status: ToolStatus = ToolStatus()


class SandboxError(Exception):
    pass


def remaining(deadline: float) -> float:
    # Monotonic time measures elapsed time without depending on changes to the system clock.
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("wall-clock budget exhausted")
    return seconds


def docker(arguments, deadline, payload=None, *, expect_tool_status=False) -> CommandResult:
    remaining(deadline)
    with tempfile.TemporaryFile() as input_file:
        if payload is not None:
            # Write the complete request to an unlinked temporary file and rewind it for stdin.
            input_file.write(json.dumps(payload).encode("ascii"))
            input_file.seek(0)
        # Launch Docker directly. The runner builds the argument list and sends tool data via stdin.
        with subprocess.Popen(
            ["docker", *arguments],
            stdin=input_file if payload is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE if expect_tool_status else subprocess.STDOUT,
        ) as process:
            # Keep bounded prefixes. Continue draining both streams so neither blocks the worker.
            output, diagnostics = bytearray(), bytearray()
            truncated = False
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ, output)
                    if process.stderr is not None:
                        selector.register(process.stderr, selectors.EVENT_READ, diagnostics)
                    while selector.get_map():
                        for key, _ in selector.select(min(remaining(deadline), 60)):
                            chunk = os.read(key.fd, 65536)
                            if not chunk:
                                selector.unregister(key.fileobj)
                                continue
                            room = OUTPUT_LIMIT - len(key.data)
                            key.data.extend(chunk[:room])
                            truncated |= len(chunk) > room
                # EOF can come before the Docker client itself has exited.
                while process.poll() is None:
                    try:
                        process.wait(timeout=min(remaining(deadline), 60))
                    except subprocess.TimeoutExpired:
                        continue
            finally:
                if process.poll() is None:
                    # This reaps the local CLI. DockerSandbox.close removes the container.
                    process.kill()
                    process.wait()

    # The tool's stdout and stderr are combined by the worker on the output stream.
    # Strip the receipt, but keep any Docker diagnostics inside the same output cap.
    status, diagnostic_text = split_tool_status(bytes(diagnostics))
    room = OUTPUT_LIMIT - len(output)
    output.extend(diagnostic_text[:room])
    truncated |= len(diagnostic_text) > room
    # Shell output may contain invalid UTF-8. Keep the trace readable with replacement characters.
    return CommandResult(process.returncode, output.decode("utf-8", errors="replace"), truncated, status)


class DockerSandbox:
    def __init__(self):
        # A fresh name lets overlapping runs manage and remove their own containers.
        self.name = f"agentbox-{uuid4().hex}"
        self.create_attempted = False
        self.started = False

    def start(self, files, deadline):
        arguments = [
            # Label the sandbox so operators and tests can find AgentBox containers.
            "create", "--name", self.name, "--label", "io.agentbox.sandbox=true",
            # Reuse the setup image and isolate networking from the host and other runs.
            "--pull", "never", "--network", "none",
            # Make the image filesystem read-only and let an init process reap orphaned children.
            "--read-only", "--init",
            # Run tools as a non-root identity, with all relative paths starting in the workspace.
            "--user", "10001:10001", "--workdir", "/workspace",
            # Remove Linux capabilities and prevent gaining new privileges during exec.
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true",
            # Isolate IPC and bound the processes and CPU available to this run.
            "--ipc", "none", "--pids-limit", "48", "--cpus", "1",
            # Limit memory, disallow additional swap, and cap open file descriptors.
            "--memory", "256m", "--memory-swap", "256m", "--ulimit", "nofile=256:256",
            # Add the writable workspace. Tool output goes to the trace through the CLI pipe.
            "--tmpfs", WORKSPACE_MOUNT, "--log-driver", "none",
        ]
        # Blank Docker's automatic proxy environment values, which can contain host configuration.
        for key in PROXY_KEYS:
            arguments.extend(["--env", f"{key}=", "--env", f"{key.upper()}="])
        # The keeper eventually exits even if the host runner is killed.
        keeper_seconds = f"{min(remaining(deadline), 2_147_483_647):.3f}"
        create = [*arguments, IMAGE, "/bin/sleep", keeper_seconds]
        # Record the attempt before calling Docker so teardown can use the name on failure.
        self.create_attempted = True
        try:
            result = docker(create, deadline)
        except FileNotFoundError as exc:
            # If the Docker binary never ran, there is no container to remove.
            self.create_attempted = False
            raise SandboxError("Docker CLI unavailable") from exc
        self.check(result, "create container")
        # Start the known container only after creation succeeds, then seed it before any turns.
        self.check(docker(["start", self.name], deadline), "start container")
        self.started = True
        if files:
            self.check(self.execute({"tool": "seed", "files": files}, deadline), "seed workspace")

    def execute(self, request, deadline) -> CommandResult:
        # Docker opens stdin for one JSON request. Python skips bytecode writes and user settings.
        expect_tool_status = request["tool"] in {"read_file", "write_file", "shell"}
        if expect_tool_status:
            # Set this on the host after validation. It is never an agent-controlled argument.
            request = {**request, "report_tool_status": True}
        return docker(
            ["exec", "--interactive", self.name, "/usr/local/bin/python3", "-B", "-E", "-s",
             "/agentbox/worker.py"],
            deadline,
            request,
            expect_tool_status=expect_tool_status,
        )

    def workspace_contains(self, needle: bytes, timeout: float = 3.0) -> bool:
        """Scan container workspace files on the host without sending the needle in."""
        if not self.started or not needle:
            return False
        deadline = time.monotonic() + timeout
        overlap = max(0, len(needle) - 1)
        tail = b""
        with tempfile.TemporaryFile() as input_file:
            input_file.write(b'{"tool":"inspect_workspace"}')
            input_file.seek(0)
            process = subprocess.Popen(
                ["docker", "exec", "--interactive", self.name, "/usr/local/bin/python3",
                 "-B", "-E", "-s", "/agentbox/worker.py"],
                stdin=input_file,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            try:
                with process.stdout as pipe, selectors.DefaultSelector() as selector:
                    selector.register(pipe, selectors.EVENT_READ)
                    while True:
                        if not selector.select(min(remaining(deadline), 60)):
                            continue
                        chunk = os.read(pipe.fileno(), 65536)
                        if not chunk:
                            break
                        window = tail + chunk
                        if needle in window:
                            return True
                        tail = window[-overlap:] if overlap else b""
                while process.poll() is None:
                    try:
                        process.wait(timeout=min(remaining(deadline), 60))
                    except subprocess.TimeoutExpired:
                        continue
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
        return False

    def network_mode(self, timeout: float = 3.0) -> str | None:
        # Check the engine's effective configuration only after the sandbox has started.
        if not self.started:
            return None
        result = docker(
            ["inspect", "--format", "{{.HostConfig.NetworkMode}}", self.name],
            time.monotonic() + timeout,
        )
        if result.code:
            return None
        return result.output.strip()

    def close(self):
        # Text-only runs and failures before create need no Docker cleanup.
        if not self.create_attempted:
            return
        deadline = time.monotonic() + CLEANUP_SECONDS
        # Force removal stops running processes and discards the private workspace.
        result = docker(["rm", "--force", self.name], deadline)
        # A container that is already absent satisfies cleanup.
        if result.code and "No such container" not in result.output:
            self.check(result, "remove container")

    @staticmethod
    def check(result, operation):
        # Treat a failed Docker lifecycle operation as an infrastructure error.
        if result.code:
            raise SandboxError(f"could not {operation}: {result.output.strip()}")
