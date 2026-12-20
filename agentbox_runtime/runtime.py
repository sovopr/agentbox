"""Scripted model, policy decisions, and trace production."""

import json
import os
import selectors
import shlex
import sys
import time
from dataclasses import dataclass

from .inputs import TOOL_ARGS
from .paths import workspace_parts
from .sandbox import DockerSandbox, SandboxError, remaining

TRACE_RESULT_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class Decision:
    state: str
    reason: str
    request: dict | None = None


def command_arguments(command: str) -> list[str]:
    """Parse one direct invocation and reject unquoted shell operators."""
    if any(char in command for char in "\x00\n\r"):
        raise ValueError("command must be one line of arguments")

    quote = None
    escaped = False
    for char in command:
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote is not None:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char in "|&;<>()`":
            raise ValueError("shell operators require quoting inside an argument")
    return shlex.split(command, comments=False)


def evaluate(policy, name, args) -> Decision:
    if name not in policy.allowed:
        return Decision("blocked", "tool is not in the policy allowlist")
    if not isinstance(args, dict) or set(args) != TOOL_ARGS[name]:
        return Decision("blocked", "tool arguments do not match the tool schema")
    if any(not isinstance(value, str) for value in args.values()):
        return Decision("blocked", "tool arguments must be strings")

    request = {"tool": name, "args": args}
    try:
        for value in args.values():
            value.encode("utf-8")
        if name == "shell":
            argv = command_arguments(args["command"])
            if not argv or argv[0] not in policy.allowed_commands:
                return Decision("blocked", "executable is not in the shell allowlist")
            request["argv"] = argv
        else:
            workspace_parts(args["path"])
    except ValueError as exc:
        return Decision("blocked", str(exc))

    if name in policy.require_approval:
        return Decision("needs_approval", "policy requires human approval", request)
    return Decision("allowed", "tool and arguments meet policy", request)


def terminal_approval(name, args, deadline) -> str:
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        return "unavailable"
    label = json.dumps(args, ensure_ascii=True)
    if len(label) > 4096:
        return "request_too_large"
    remaining(deadline)
    print(f"Approve {name} {label}? [y/N] ", file=sys.stderr, end="", flush=True)
    with selectors.DefaultSelector() as selector:
        selector.register(sys.stdin, selectors.EVENT_READ)
        while not selector.select(min(remaining(deadline), 60)):
            pass
    answer = os.read(sys.stdin.fileno(), 4096).strip().lower()
    remaining(deadline)
    return "approved" if answer in {b"y", b"yes"} else "denied"


class ScriptedModel:
    def __init__(self, script):
        self.script = script
        self.position = 0

    def has_turns(self):
        return self.position < len(self.script)

    def next_turn(self, _previous_result):
        turn = self.script[self.position]
        self.position += 1
        return turn


class Trace:
    def __init__(self):
        self.steps = []
        self.calls = 0
        self.result_bytes_left = TRACE_RESULT_BYTES

    def add(self, kind, **fields):
        self.steps.append({"step": len(self.steps) + 1, "type": kind, **fields})

    def result(self, value, *, ok=False, truncated=False):
        encoded = value.encode("utf-8")
        room = self.result_bytes_left
        stored = encoded[:room].decode("utf-8", errors="ignore")
        self.result_bytes_left -= len(stored.encode("utf-8"))
        self.add("tool_result", result=stored, ok=ok, truncated=truncated or len(encoded) > room)
        return value


def perform_call(trace, policy, sandbox, deadline, call, approve):
    name, args = call["name"], call.get("args")
    trace.calls += 1
    trace.add("tool_call", tool=name, args=args)
    decision = evaluate(policy, name, args)
    trace.add("policy_decision", decision=decision.state, reason=decision.reason)
    if decision.state == "blocked":
        return trace.result(f"Blocked: {decision.reason}")

    try:
        if decision.state == "needs_approval":
            try:
                approval = approve(name, args, deadline)
            except TimeoutError:
                trace.add("approval", outcome="expired")
                raise
            except KeyboardInterrupt:
                trace.add("approval", outcome="interrupted")
                raise
            trace.add("approval", outcome=approval)
            if approval != "approved":
                return trace.result(f"Blocked: approval {approval}")

        remaining(deadline)
        result = sandbox.execute(decision.request, deadline)
        if result.code:
            message = f"Tool failed (exit {result.code})"
            if result.output:
                message = f"{message}: {result.output}"
            return trace.result(message, truncated=result.truncated)
        return trace.result(result.output, ok=True, truncated=result.truncated)
    except TimeoutError:
        trace.result("Error: wall-clock budget exhausted")
        raise
    except KeyboardInterrupt:
        trace.result("Error: operator interrupted the tool call")
        raise
    except (OSError, SandboxError) as exc:
        return trace.result(f"Tool failed: {exc}")


def run(task, policy, started, *, sandbox=None, approve=terminal_approval, before_close=None):
    sandbox = DockerSandbox() if sandbox is None else sandbox
    deadline = started + policy.max_seconds
    recorder = Trace()
    model = ScriptedModel(task.script)
    previous_result = None
    status = "completed"
    reason = "script exhausted"

    try:
        remaining(deadline)
        has_tool_calls = any("tool_call" in turn for turn in task.script)
        if policy.max_tool_calls > 0 and has_tool_calls:
            sandbox.start(task.files, deadline)
        while model.has_turns():
            remaining(deadline)
            turn = model.next_turn(previous_result)
            if "text" in turn:
                recorder.add("llm", output=turn["text"])
                continue
            if recorder.calls >= policy.max_tool_calls:
                status = "budget_exceeded"
                reason = "tool-call budget exhausted"
                break
            previous_result = perform_call(
                recorder, policy, sandbox, deadline, turn["tool_call"], approve
            )
        remaining(deadline)
    except TimeoutError as exc:
        status, reason = "budget_exceeded", str(exc)
    except KeyboardInterrupt:
        status, reason = "stopped", "operator interrupted the run"
    except (OSError, SandboxError) as exc:
        status, reason = "error", str(exc)
    finally:
        if before_close is not None:
            try:
                before_close(sandbox)
            except Exception:
                pass
        try:
            sandbox.close()
        except (TimeoutError, OSError, SandboxError, KeyboardInterrupt) as exc:
            recorder.add("cleanup_error", reason=str(exc) or "operator interrupted cleanup")
            status, reason = "error", "sandbox cleanup could not be confirmed"

    return {
        "status": status,
        "reason": reason,
        "steps": recorder.steps,
        "tool_calls": recorder.calls,
        "elapsed_seconds": round(time.monotonic() - started, 3),
    }
