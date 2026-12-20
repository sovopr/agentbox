"""Docker boundary. Tool data travels over stdin, never as Docker options."""

import json
import os
import selectors
import subprocess
import tempfile
import time
from dataclasses import dataclass
from uuid import uuid4

IMAGE = "agentbox-worker:local"
WORKSPACE_MOUNT = "/workspace:rw,nosuid,nodev,noexec,size=32m,uid=10001,gid=10001,mode=0700"
OUTPUT_LIMIT = 128 * 1024
CLEANUP_SECONDS = 3
PROXY_KEYS = ("http_proxy", "https_proxy", "ftp_proxy", "all_proxy", "no_proxy")


@dataclass(frozen=True)
class CommandResult:
    code: int
    output: str
    truncated: bool


class SandboxError(Exception):
    pass


def remaining(deadline: float) -> float:
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("wall-clock budget exhausted")
    return seconds


def docker(arguments, deadline, payload=None) -> CommandResult:
    remaining(deadline)
    with tempfile.TemporaryFile() as input_file:
        if payload is not None:
            input_file.write(json.dumps(payload).encode("ascii"))
            input_file.seek(0)
        process = subprocess.Popen(
            ["docker", *arguments],
            stdin=input_file if payload is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        output = bytearray()
        truncated = False
        try:
            with process.stdout as pipe, selectors.DefaultSelector() as selector:
                selector.register(pipe, selectors.EVENT_READ)
                while True:
                    if not selector.select(min(remaining(deadline), 60)):
                        continue
                    chunk = os.read(pipe.fileno(), 65536)
                    if not chunk:
                        break
                    room = OUTPUT_LIMIT - len(output)
                    output.extend(chunk[:room])
                    truncated |= len(chunk) > room
            while process.poll() is None:
                try:
                    process.wait(timeout=min(remaining(deadline), 60))
                except subprocess.TimeoutExpired:
                    continue
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
    return CommandResult(process.returncode, output.decode("utf-8", errors="replace"), truncated)


class DockerSandbox:
    def __init__(self):
        self.name = f"agentbox-{uuid4().hex}"
        self.create_attempted = False
        self.started = False

    def start(self, files, deadline):
        arguments = [
            "create", "--name", self.name, "--label", "io.agentbox.sandbox=true",
            "--pull", "never", "--network", "none", "--read-only", "--init",
            "--user", "10001:10001", "--workdir", "/workspace",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true",
            "--ipc", "none", "--pids-limit", "48", "--cpus", "1",
            "--memory", "256m", "--memory-swap", "256m", "--ulimit", "nofile=256:256",
            "--tmpfs", WORKSPACE_MOUNT, "--log-driver", "none",
        ]
        for key in PROXY_KEYS:
            arguments.extend(["--env", f"{key}=", "--env", f"{key.upper()}="])
        # The keeper eventually exits even if the host runner is killed.
        keeper_seconds = f"{min(remaining(deadline), 2_147_483_647):.3f}"
        create = [*arguments, IMAGE, "/bin/sleep", keeper_seconds]
        self.create_attempted = True
        try:
            result = docker(create, deadline)
        except FileNotFoundError as exc:
            self.create_attempted = False
            raise SandboxError("Docker CLI unavailable") from exc
        self.check(result, "create container")
        self.check(docker(["start", self.name], deadline), "start container")
        self.started = True
        if files:
            self.check(self.execute({"tool": "seed", "files": files}, deadline), "seed workspace")

    def execute(self, request, deadline) -> CommandResult:
        return docker(
            ["exec", "--interactive", self.name, "/usr/local/bin/python3", "-B", "-E", "-s",
             "/agentbox/worker.py"],
            deadline,
            request,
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
        if not self.create_attempted:
            return
        deadline = time.monotonic() + CLEANUP_SECONDS
        result = docker(["rm", "--force", self.name], deadline)
        if result.code and "No such container" not in result.output:
            self.check(result, "remove container")

    @staticmethod
    def check(result, operation):
        if result.code:
            raise SandboxError(f"could not {operation}: {result.output.strip()}")
