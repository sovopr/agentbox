"""Tool entry point. This file runs inside the container."""

import json
import os
import secrets
import shutil
import stat
import sys
from contextlib import contextmanager

try:
    from .paths import MAX_FILE_BYTES, workspace_parts
except ImportError:
    from paths import MAX_FILE_BYTES, workspace_parts

WORKSPACE = "/workspace"
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
EXECUTABLE_PATH = "/usr/local/bin:/usr/bin:/bin"
INSPECT_TOTAL_BYTES = 32 * 1024 * 1024
INSPECT_MAX_DEPTH = 64


@contextmanager
def parent_directory(path, *, create=False):
    *parents, leaf = workspace_parts(path)
    descriptor = os.open(WORKSPACE, DIRECTORY_FLAGS)
    try:
        for part in parents:
            if create:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=descriptor)
                except FileExistsError:
                    pass
            child = os.open(part, DIRECTORY_FLAGS, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        yield descriptor, leaf
    finally:
        os.close(descriptor)


def read_file(path):
    with parent_directory(path) as (parent, leaf):
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        descriptor = os.open(leaf, flags, dir_fd=parent)
        with os.fdopen(descriptor, "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise ValueError("path does not name a regular file")
            content = source.read(MAX_FILE_BYTES + 1)
    if len(content) > MAX_FILE_BYTES:
        raise ValueError(f"file exceeds the {MAX_FILE_BYTES}-byte read limit")
    content.decode("utf-8")
    sys.stdout.buffer.write(content)


def write_file(path, content):
    data = content.encode("utf-8")
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"content exceeds the {MAX_FILE_BYTES}-byte write limit")
    with parent_directory(path, create=True) as (parent, leaf):
        try:
            existing = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(existing.st_mode):
                raise ValueError("destination is not a regular file")

        temporary = ".agentbox-" + secrets.token_hex(12)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        descriptor = os.open(temporary, flags, 0o600, dir_fd=parent)
        try:
            with os.fdopen(descriptor, "wb") as destination:
                destination.write(data)
            os.replace(temporary, leaf, src_dir_fd=parent, dst_dir_fd=parent)
        finally:
            try:
                os.unlink(temporary, dir_fd=parent)
            except FileNotFoundError:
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


def main():
    request = json.load(sys.stdin)
    tool = request["tool"]
    if tool == "seed":
        for path, content in request["files"].items():
            write_file(path, content)
    elif tool == "inspect_workspace":
        inspect_workspace()
    elif tool == "read_file":
        read_file(request["args"]["path"])
    elif tool == "write_file":
        write_file(**request["args"])
        print("File written.")
    elif tool == "shell":
        argv = request["argv"]
        executable = shutil.which(argv[0], path=EXECUTABLE_PATH)
        if executable is None:
            raise ValueError(f"command unavailable: {argv[0]}")
        devnull = os.open(os.devnull, os.O_RDONLY)
        try:
            os.dup2(devnull, 0)
        finally:
            os.close(devnull)
        os.dup2(sys.stdout.fileno(), sys.stderr.fileno())
        os.execv(executable, argv)
    else:
        raise ValueError("unknown worker request")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
