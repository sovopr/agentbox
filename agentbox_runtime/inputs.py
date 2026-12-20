"""Parse the task and policy before any agent work is dispatched."""

import json
import math
import os
import stat
from dataclasses import dataclass
from pathlib import Path

import yaml

from .paths import MAX_FILE_BYTES, workspace_parts

TOOL_ARGS = {
    "read_file": frozenset({"path"}),
    "write_file": frozenset({"path", "content"}),
    "shell": frozenset({"command"}),
}


MAX_YAML_NODES = 4096


class UniqueKeysLoader(yaml.SafeLoader):
    """Reject duplicate policy keys, YAML aliases, and oversized node trees."""

    def __init__(self, stream):
        super().__init__(stream)
        self._node_count = 0

    def compose_node(self, parent, index):
        if isinstance(self.peek_event(), yaml.AliasEvent):
            raise ValueError("policy files must not use YAML aliases")
        self._node_count += 1
        if self._node_count > MAX_YAML_NODES:
            raise ValueError("policy exceeds maximum YAML node limit")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep=deep)
        if len(node.value) != len(mapping):
            raise ValueError("policy mappings must have unique keys")
        return mapping


@dataclass(frozen=True)
class Policy:
    allowed: frozenset[str]
    require_approval: frozenset[str]
    allowed_commands: frozenset[str]
    max_tool_calls: int
    max_seconds: float


@dataclass(frozen=True)
class Task:
    prompt: str
    files: dict[str, str]
    script: list[dict]


def read_bounded(path: Path, limit: int) -> str:
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as file:
        if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            raise ValueError(f"{path.name} must be a regular file")
        content = file.read(limit + 1)
    if len(content) > limit:
        raise ValueError(f"{path.name} exceeds the {limit}-byte input limit")
    return content.decode("utf-8")


def mapping(value, field, *, allow_none=False):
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
    return frozenset(value)


def load_policy(path: Path) -> Policy:
    value = yaml.load(read_bounded(path, 64 * 1024), Loader=UniqueKeysLoader)
    policy = mapping(value, "policy")
    tools = mapping(policy.get("tools"), "tools")
    budget = mapping(policy.get("budget"), "budget")
    allowed = names(tools.get("allowed"), "tools.allowed", allow_none="allowed" in tools)
    approval = names(tools.get("require_approval", []), "tools.require_approval", allow_none=True)
    if (allowed | approval) - TOOL_ARGS.keys():
        raise ValueError("policy lists an unknown tool")
    shell = mapping(tools.get("shell", {}), "tools.shell", allow_none=True)
    commands = names(shell.get("allowed_commands", []), "tools.shell.allowed_commands", allow_none=True)
    if any(not name or not name.isascii() or not name[0].isalnum()
           or any(not (char.isalnum() or char in "-_.+") for char in name)
           for name in commands):
        raise ValueError("shell allowlist entries must be executable names")

    calls = budget.get("max_tool_calls")
    if type(calls) is not int or calls < 0:
        raise ValueError("budget.max_tool_calls must be a nonnegative integer")
    seconds = budget.get("max_seconds")
    if type(seconds) not in {int, float} or not math.isfinite(seconds) or seconds < 0:
        raise ValueError("budget.max_seconds must be a finite nonnegative number")
    return Policy(allowed, approval, commands, calls, float(seconds))


def unique_json_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("task objects must have unique keys")
    return result


def reject_json_constant(value):
    raise ValueError(f"invalid JSON number: {value}")


def finite_json_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("task contains a number outside the supported finite range")
    return number


def load_task(path: Path) -> Task:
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
        path = "/".join(workspace_parts(path))
        path.encode("utf-8")
        if path in normalized:
            raise ValueError("workspace_files contains duplicate relative paths")
        if not isinstance(content, str) or len(content.encode("utf-8")) > MAX_FILE_BYTES:
            raise ValueError(f"workspace file must be text of at most {MAX_FILE_BYTES} bytes")
        normalized[path] = content

    script = task.get("script")
    if not isinstance(script, list):
        raise ValueError("script must be an array")
    for index, turn in enumerate(script, start=1):
        if not isinstance(turn, dict) or len(turn) != 1:
            raise ValueError(f"script turn {index} must contain exactly one text or tool_call")
        if isinstance(turn.get("text"), str):
            continue
        call = turn.get("tool_call")
        if not isinstance(call, dict) or not isinstance(call.get("name"), str):
            raise ValueError(f"script turn {index} has no valid text or tool name")
    return Task(prompt, normalized, script)
