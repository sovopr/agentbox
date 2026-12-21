"""Parse the task and policy before any agent work is dispatched."""

import json
import math
import os
import stat
from dataclasses import dataclass
from pathlib import Path

import yaml

from .paths import MAX_FILE_BYTES, workspace_parts

# This is the public tool contract. The policy separately decides which tools are enabled.
TOOL_ARGS = {
    "read_file": frozenset({"path"}),
    "write_file": frozenset({"path", "content"}),
    "shell": frozenset({"command"}),
}


# Bound parser work as well as file size. Small source files can contain many YAML nodes.
MAX_YAML_NODES = 4096


class UniqueKeysLoader(yaml.SafeLoader):
    """Reject duplicate policy keys, YAML aliases, and oversized node trees."""

    def __init__(self, stream):
        # SafeLoader restricts YAML construction to data types. Keep one counter per input.
        super().__init__(stream)
        self._node_count = 0

    def compose_node(self, parent, index):
        # Inspect the next event before PyYAML can resolve a reference to another node.
        if isinstance(self.peek_event(), yaml.AliasEvent):
            raise ValueError("policy files must not use YAML aliases")
        self._node_count += 1
        if self._node_count > MAX_YAML_NODES:
            raise ValueError("policy exceeds maximum YAML node limit")
        # Let PyYAML build the node once it has passed these input limits.
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep=deep)
        # A dictionary collapses duplicate keys. A shorter dictionary reveals an ambiguity.
        if len(node.value) != len(mapping):
            raise ValueError("policy mappings must have unique keys")
        return mapping


@dataclass(frozen=True)
class Policy:
    # The parser converts operator input to immutable values used by the runner.
    allowed: frozenset[str]
    require_approval: frozenset[str]
    allowed_commands: frozenset[str]
    max_tool_calls: int
    max_seconds: float


@dataclass(frozen=True)
class Task:
    # The prompt describes the task. The script drives the model and files seed its workspace.
    prompt: str
    files: dict[str, str]
    script: list[dict]


def read_bounded(path: Path, limit: int) -> str:
    # Nonblocking open lets us inspect the file type without waiting on a named pipe.
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as file:
        # Check the open descriptor so validation and reading refer to the same file.
        if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            raise ValueError(f"{path.name} must be a regular file")
        # One extra byte distinguishes an input at the limit from an oversized input.
        content = file.read(limit + 1)
    if len(content) > limit:
        raise ValueError(f"{path.name} exceeds the {limit}-byte input limit")
    return content.decode("utf-8")


def mapping(value, field, *, allow_none=False):
    # The caller decides which blank YAML sections can mean an empty mapping.
    if value is None and allow_none:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{field} must be an object")
    return value


def names(value, field, *, allow_none=False):
    if value is None and allow_none:
        return frozenset()
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ValueError(f"{field} must be a list of strings")
    # Membership checks use sets. Repeating a tool name grants it no additional access.
    return frozenset(value)


def load_policy(path: Path) -> Policy:
    # Apply the input byte limit before parsing, then check the document's outer shape.
    value = yaml.load(read_bounded(path, 64 * 1024), Loader=UniqueKeysLoader)
    policy = mapping(value, "policy")
    tools = mapping(policy.get("tools"), "tools")
    budget = mapping(policy.get("budget"), "budget")
    # An explicitly blank allowed list means deny all. Omitting the required key is an error.
    allowed = names(tools.get("allowed"), "tools.allowed", allow_none="allowed" in tools)
    approval = names(tools.get("require_approval", []), "tools.require_approval", allow_none=True)
    # Take the union to catch misspelled tool names in either list, including approval-only names.
    if (allowed | approval) - TOOL_ARGS.keys():
        raise ValueError("policy lists an unknown tool")
    shell = mapping(tools.get("shell", {}), "tools.shell", allow_none=True)
    commands = names(shell.get("allowed_commands", []), "tools.shell.allowed_commands", allow_none=True)
    # Policy entries are executable names. File paths and command arguments belong elsewhere.
    if any(not name or not name.isascii() or not name[0].isalnum()
           or any(not (char.isalnum() or char in "-_.+") for char in name)
           for name in commands):
        raise ValueError("shell allowlist entries must be executable names")

    calls = budget.get("max_tool_calls")
    # Use an exact type check because a Python bool otherwise counts as an int.
    if type(calls) is not int or calls < 0:
        raise ValueError("budget.max_tool_calls must be a nonnegative integer")
    seconds = budget.get("max_seconds")
    # The deadline needs a finite number. Zero is valid and is handled by the run loop.
    if type(seconds) not in {int, float} or not math.isfinite(seconds) or seconds < 0:
        raise ValueError("budget.max_seconds must be a finite nonnegative number")
    return Policy(allowed, approval, commands, calls, float(seconds))


def unique_json_object(pairs):
    # The parser provides raw key-value pairs so repeated keys can be detected.
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("task objects must have unique keys")
    return result


def reject_json_constant(value):
    # Python's JSON parser accepts NaN and Infinity by default. The trace format uses strict JSON.
    raise ValueError(f"invalid JSON number: {value}")


def finite_json_float(value):
    # Valid JSON number syntax can still overflow Python's float representation.
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("task contains a number outside the supported finite range")
    return number


def load_task(path: Path) -> Task:
    # Use hooks so the parser rejects ambiguous keys and unsupported numbers at input time.
    value = json.loads(
        read_bounded(path, 1024 * 1024),
        object_pairs_hook=unique_json_object,
        parse_constant=reject_json_constant,
        parse_float=finite_json_float,
    )
    task = mapping(value, "task file")
    prompt = task.get("task", "")
    if not isinstance(prompt, str):
        raise ValueError("task must be text")

    files = mapping(task.get("workspace_files", {}), "workspace_files", allow_none=True)
    normalized = {}
    for path, content in files.items():
        # Normalize before checking duplicates so ./notes.txt and notes.txt are the same destination.
        path = "/".join(workspace_parts(path))
        # Encoding checks reject strings that cannot cross the host-to-worker interface.
        path.encode("utf-8")
        if path in normalized:
            raise ValueError("workspace_files contains duplicate relative paths")
        if not isinstance(content, str) or len(content.encode("utf-8")) > MAX_FILE_BYTES:
            raise ValueError(f"workspace file must be text of at most {MAX_FILE_BYTES} bytes")
        normalized[path] = content

    script = task.get("script")
    if not isinstance(script, list):
        raise ValueError("script must be an array")
    # Validate turn shape now. Tool argument checks happen per call so a bad call can be traced.
    for index, turn in enumerate(script, start=1):
        if not isinstance(turn, dict) or len(turn) != 1:
            raise ValueError(f"script turn {index} must contain exactly one text or tool_call")
        if isinstance(turn.get("text"), str):
            continue
        call = turn.get("tool_call")
        # An unknown string name remains a tool attempt and will be denied by policy.
        if not isinstance(call, dict) or not isinstance(call.get("name"), str):
            raise ValueError(f"script turn {index} has no valid text or tool name")
    return Task(prompt, normalized, script)
