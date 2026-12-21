"""Tool entry point. This file runs inside the container."""

import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
from contextlib import contextmanager

# Package imports work in tests. The image runs this file directly beside paths.py.
try:
    from .paths import MAX_FILE_BYTES, workspace_parts
    from .tool_status import ToolStatus
except ImportError:
    from paths import MAX_FILE_BYTES, workspace_parts
    from tool_status import ToolStatus

# The host mounts this path privately for each run.
WORKSPACE = "/workspace"
# Open directory components only and refuse to follow symlinks while walking them.
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
# Resolve policy-approved executable names from image-owned paths, never the workspace.
EXECUTABLE_PATH = "/usr/local/bin:/usr/bin:/bin"
INSPECT_TOTAL_BYTES = 32 * 1024 * 1024
INSPECT_MAX_DEPTH = 64


@contextmanager
def parent_directory(path, *, create=False):
    # The final component is the filename. The earlier components identify its directory.
    *parents, leaf = workspace_parts(path)
    descriptor = os.open(WORKSPACE, DIRECTORY_FLAGS)
    try:
        for part in parents:
            if create:
                try:
                    # Create missing directories one component at a time with private permissions.
                    os.mkdir(part, mode=0o700, dir_fd=descriptor)
                except FileExistsError:
                    # The next open verifies that an existing entry is a real directory.
                    pass
            # Resolve this component relative to the directory that is already open.
            child = os.open(part, DIRECTORY_FLAGS, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        # The caller receives an open handle to the parent and the separate filename.
        yield descriptor, leaf
    finally:
        # Close the last handle regardless of a traversal or file-operation error.
        os.close(descriptor)


def read_file(path):
    with parent_directory(path) as (parent, leaf):
        # Open without following links or blocking before we can check the file type.
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        descriptor = os.open(leaf, flags, dir_fd=parent)
        with os.fdopen(descriptor, "rb") as source:
            # Check the descriptor used for the read. A path could change after a lookup by name.
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise ValueError("path does not name a regular file")
            # Read at most the byte limit plus one byte to detect oversized input.
            content = source.read(MAX_FILE_BYTES + 1)
    if len(content) > MAX_FILE_BYTES:
        raise ValueError(f"file exceeds the {MAX_FILE_BYTES}-byte read limit")
    # Validate UTF-8, then return the original bytes so the exact text and newlines survive.
    content.decode("utf-8")
    sys.stdout.buffer.write(content)


def write_file(path, content):
    # Count UTF-8 bytes before opening or creating a destination.
    data = content.encode("utf-8")
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"content exceeds the {MAX_FILE_BYTES}-byte write limit")
    with parent_directory(path, create=True) as (parent, leaf):
        try:
            # Inspect the existing directory entry itself, without following a link.
            existing = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            # Missing destinations are valid. The replacement below will create the name.
            pass
        else:
            if not stat.S_ISREG(existing.st_mode):
                raise ValueError("destination is not a regular file")

        # Use an exclusive private temporary file beside the destination.
        temporary = ".agentbox-" + secrets.token_hex(12)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        descriptor = os.open(temporary, flags, 0o600, dir_fd=parent)
        try:
            with os.fdopen(descriptor, "wb") as destination:
                destination.write(data)
            # Publish the complete text atomically. A failed write leaves the old file intact.
            os.replace(temporary, leaf, src_dir_fd=parent, dst_dir_fd=parent)
        finally:
            try:
                os.unlink(temporary, dir_fd=parent)
            except FileNotFoundError:
                # A successful replace already moved the temporary name to its final name.
                pass


def _stream_directory(dir_fd, depth, remaining_bytes):
    if depth > INSPECT_MAX_DEPTH or remaining_bytes <= 0:
        return remaining_bytes
    for name in sorted(os.listdir(dir_fd)):
        if remaining_bytes <= 0:
            break
        try:
            info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError:
            continue
        if stat.S_ISDIR(info.st_mode):
            try:
                child_fd = os.open(name, DIRECTORY_FLAGS, dir_fd=dir_fd)
            except OSError:
                continue
            try:
                remaining_bytes = _stream_directory(child_fd, depth + 1, remaining_bytes)
            finally:
                os.close(child_fd)
        elif stat.S_ISREG(info.st_mode):
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
            except OSError:
                continue
            with os.fdopen(fd, "rb") as source:
                if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                    continue
                while remaining_bytes > 0:
                    chunk = source.read(min(65536, remaining_bytes))
                    if not chunk:
                        break
                    sys.stdout.buffer.write(chunk)
                    remaining_bytes -= len(chunk)
                sys.stdout.buffer.write(b"\x00")
    return remaining_bytes


def inspect_workspace():
    """Stream regular workspace file contents without following symlinks."""
    root_fd = os.open(WORKSPACE, DIRECTORY_FLAGS)
    try:
        _stream_directory(root_fd, 0, INSPECT_TOTAL_BYTES)
    finally:
        os.close(root_fd)
        sys.stdout.buffer.flush()


def execute_request(request):
    tool = request["tool"]
    if tool == "seed":
        # Use the same workspace writer for initial files and later write_file requests.
        for path, content in request["files"].items():
            write_file(path, content)
    elif tool == "inspect_workspace":
        inspect_workspace()
    elif tool == "read_file":
        read_file(request["args"]["path"])
    elif tool == "write_file":
        write_file(**request["args"])
        # Keep tool output short. The requested text is already present in the call record.
        print("File written.")
    elif tool == "shell":
        # Use the exact argument list checked by policy on the host.
        argv = request["argv"]
        executable = shutil.which(argv[0], path=EXECUTABLE_PATH)
        if executable is None:
            raise ValueError(f"command unavailable: {argv[0]}")
        if request.get("report_tool_status"):
            # Keep the worker alive to report the actual program's exit code.
            # The program's two output streams both go to stdout, leaving stderr for the receipt.
            with subprocess.Popen(argv, executable=executable, stdin=subprocess.DEVNULL,
                                  stderr=subprocess.STDOUT) as command:
                code = command.wait()
            # Convert Python's negative signal number to the usual shell-style exit status.
            return code if code >= 0 else 128 - code
        # The program's stdin is empty. The original stdin was for the runner protocol.
        devnull = os.open(os.devnull, os.O_RDONLY)
        try:
            os.dup2(devnull, 0)
        finally:
            os.close(devnull)
        # Merge stderr into stdout, then replace this process with the approved executable.
        os.dup2(sys.stdout.fileno(), sys.stderr.fileno())
        os.execv(executable, argv)
    else:
        raise ValueError("unknown worker request")
    return 0


def main():
    # This process handles one runner request and exits.
    request = json.load(sys.stdin)
    if not request.get("report_tool_status"):
        return execute_request(request)

    try:
        code = execute_request(request)
    except (OSError, ValueError) as exc:
        # File tools can run and fail. If the shell launch itself failed, no program ran.
        status = ToolStatus(False, None) if request["tool"] == "shell" else ToolStatus(True, 1)
        print(f"Error: {exc}")
        code = 1
    else:
        status = ToolStatus(True, code)

    # The host removes this receipt from the trace's human-readable result text.
    sys.stderr.buffer.write(status.encode())
    sys.stderr.buffer.flush()
    return code


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as exc:
        # Send tool failures back as a short diagnostic and a nonzero process status.
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
