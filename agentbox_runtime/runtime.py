"""Scripted model, policy decisions, and trace production."""

import json
import os
import selectors
import shlex
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial

from .inputs import TOOL_ARGS
from .paths import workspace_parts
from .sandbox import CommandResult, DockerSandbox, SandboxError, remaining

# Cap the total tool-result text saved across the run. Event metadata is recorded separately.
TRACE_RESULT_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class Decision:
    state: str
    reason: str
    # Only a request that passed validation can reach the worker after any required approval.
    request: dict | None = None


def command_arguments(command: str) -> list[str]:
    """Parse one direct invocation and reject unquoted shell operators."""
    # The tool accepts one line and cannot pass NUL to a process argument.
    if any(char in command for char in "\x00\n\r"):
        raise ValueError("command must be one line of arguments")

    # Track quoting before tokenization so literal punctuation in a filename remains usable.
    quote = None
    escaped = False
    for char in command:
        if escaped:
            # The preceding backslash makes this character literal for the operator check.
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote is not None:
            # Inside a quote, only the matching delimiter closes it.
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char in "|&;<>()`":
            raise ValueError("shell operators require quoting inside an argument")
    # shlex removes delimiters and handles quoting errors. It never executes the command.
    return shlex.split(command, comments=False)


def evaluate(policy, name, args) -> Decision:
    # Check the allowlist first. This also handles unknown tool names before schema lookup.
    if name not in policy.allowed:
        return Decision("blocked", "tool is not in the policy allowlist")
    if not isinstance(args, dict) or set(args) != TOOL_ARGS[name]:
        # The exact key set rejects both missing and unexpected arguments.
        return Decision("blocked", "tool arguments do not match the tool schema")
    if any(not isinstance(value, str) for value in args.values()):
        return Decision("blocked", "tool arguments must be strings")

    request = {"tool": name, "args": args}
    try:
        # Check encodability before accepting a request for approval or dispatch.
        for value in args.values():
            value.encode("utf-8")
        if name == "shell":
            argv = command_arguments(args["command"])
            if not argv or argv[0] not in policy.allowed_commands:
                return Decision("blocked", "executable is not in the shell allowlist")
            # The worker receives the checked argument list instead of parsing the string again.
            request["argv"] = argv
        else:
            # Check path syntax on the host. The worker checks the actual file in its namespace.
            workspace_parts(args["path"])
    except ValueError as exc:
        return Decision("blocked", str(exc))

    # A valid request can still require an explicit human decision before execution.
    if name in policy.require_approval:
        return Decision("needs_approval", "policy requires human approval", request)
    return Decision("allowed", "tool and arguments meet policy", request)


def terminal_approval(name, args, deadline) -> str:
    # Fail closed if the CLI cannot display a terminal prompt and read a response.
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        return "unavailable"
    # Escape control characters in user text and show the whole request or decline it.
    label = json.dumps(args, ensure_ascii=True)
    if len(label) > 4096:
        return "request_too_large"
    remaining(deadline)
    print(f"Approve {name} {label}? [y/N] ", file=sys.stderr, end="", flush=True)
    with selectors.DefaultSelector() as selector:
        # Wait only while the run has time left. Read once the terminal reports input.
        selector.register(sys.stdin, selectors.EVENT_READ)
        while not selector.select(min(remaining(deadline), 60)):
            pass
    answer = os.read(sys.stdin.fileno(), 4096).strip().lower()
    remaining(deadline)
    # A blank response or anything other than an explicit yes denies this call.
    return "approved" if answer in {b"y", b"yes"} else "denied"


class ScriptedModel:
    def __init__(self, script):
        # Keep the read position separate from the supplied script.
        self.script = script
        self.position = 0

    def has_turns(self):
        return self.position < len(self.script)

    def next_turn(self, _previous_result):
        # A real model could use the previous result. This adapter always advances in order.
        turn = self.script[self.position]
        self.position += 1
        return turn


class Trace:
    def __init__(self):
        # Each run owns its own ordered events, call counter, and output allowance.
        self.steps = []
        self.calls = 0
        self.result_bytes_left = TRACE_RESULT_BYTES

    def add(self, kind, **fields):
        # The host clock says when the event was logged. Step remains its ordering key.
        self.steps.append({
            "step": len(self.steps) + 1,
            "type": kind,
            "timestamp": datetime.now(UTC).isoformat(timespec="milliseconds"),
            **fields,
        })

    def result(self, value, *, call_id, started, dispatched=False, command: CommandResult | None = None):
        # Enforce the trace limit in UTF-8 bytes. Drop a partial character at the cut point.
        encoded = value.encode("utf-8")
        room = self.result_bytes_left
        stored = encoded[:room].decode("utf-8", errors="ignore")
        self.result_bytes_left -= len(stored.encode("utf-8"))
        # A denied call never ran. An attempted dispatch without a receipt is unknown.
        executed = False if not dispatched else None
        exit_code = backend_exit_code = None
        if command is not None:
            executed = command.tool_status.executed
            exit_code = command.tool_status.exit_code
            backend_exit_code = command.code
        self.add(
            "tool_result", call_id=call_id, result=stored,
            ok=backend_exit_code == 0,
            truncated=(command is not None and command.truncated) or len(encoded) > room,
            dispatched=dispatched, executed=executed, exit_code=exit_code, backend_exit_code=backend_exit_code,
            # Include policy and approval time. The monotonic clock measures elapsed time.
            duration_seconds=round(time.monotonic() - started, 6),
        )
        # The adapter receives the result before trace-level trimming.
        return value


def perform_call(trace, policy, sandbox, deadline, call, approve):
    name, args = call["name"], call.get("args")
    started = time.monotonic()
    # Count the attempt before validation so denied and failed calls consume budget too.
    trace.calls += 1
    # Reuse the call budget's sequence number to link related events within this run.
    call_id = f"call-{trace.calls}"
    trace.add("tool_call", call_id=call_id, tool=name, args=args)
    record_result = partial(trace.result, call_id=call_id, started=started)
    decision = evaluate(policy, name, args)
    trace.add("policy_decision", call_id=call_id, decision=decision.state, reason=decision.reason)
    if decision.state == "blocked":
        # A denial is a tool result. The script can move on without calling the worker.
        return record_result(f"Blocked: {decision.reason}")

    dispatched = False
    try:
        if decision.state == "needs_approval":
            try:
                approval = approve(name, args, deadline)
            except TimeoutError:
                # Preserve why the prompt ended before propagating the run-wide timeout.
                trace.add("approval", call_id=call_id, outcome="expired")
                raise
            except KeyboardInterrupt:
                trace.add("approval", call_id=call_id, outcome="interrupted")
                raise
            trace.add("approval", call_id=call_id, outcome=approval)
            if approval != "approved":
                # Unavailable, denied, and oversized prompts all leave the request unexecuted.
                return record_result(f"Blocked: approval {approval}")

        # Approval can consume the last seconds of the run, so check again before dispatch.
        remaining(deadline)
        dispatched = True
        result = sandbox.execute(decision.request, deadline)
        message = result.output
        if result.code:
            # Preserve the grader-facing result text based on the backend's return code.
            message = f"Tool failed (exit {result.code})"
            if result.output:
                message = f"{message}: {result.output}"
        return record_result(message, dispatched=dispatched, command=result)
    except TimeoutError:
        record_result("Error: wall-clock budget exhausted", dispatched=dispatched)
        # Timeouts terminate the run instead of merely advancing to another turn.
        raise
    except KeyboardInterrupt:
        record_result("Error: operator interrupted the tool call", dispatched=dispatched)
        raise
    except (OSError, SandboxError) as exc:
        # Ordinary tool errors still return a result and allow the next scripted turn.
        return record_result(f"Tool failed: {exc}", dispatched=dispatched)


def run(task, policy, started, *, sandbox=None, approve=terminal_approval, before_close=None):
    # Tests can supply an in-memory sandbox. Normal CLI calls use Docker.
    sandbox = DockerSandbox() if sandbox is None else sandbox
    # Use the same monotonic deadline for startup, approval, and every tool call.
    deadline = started + policy.max_seconds
    recorder = Trace()
    model = ScriptedModel(task.script)
    previous_result = None
    status = "completed"
    reason = "script exhausted"

    try:
        remaining(deadline)
        # A text-only task and a zero-call budget need no container startup.
        has_tool_calls = any("tool_call" in turn for turn in task.script)
        if policy.max_tool_calls > 0 and has_tool_calls:
            sandbox.start(task.files, deadline)
        while model.has_turns():
            remaining(deadline)
            turn = model.next_turn(previous_result)
            if "text" in turn:
                # Text is traceable model output. It consumes time but no tool budget.
                recorder.add("llm", output=turn["text"])
                continue
            if recorder.calls >= policy.max_tool_calls:
                # Stop on the first tool turn beyond the cap without dispatching that turn.
                status = "budget_exceeded"
                reason = "tool-call budget exhausted"
                break
            previous_result = perform_call(
                recorder, policy, sandbox, deadline, turn["tool_call"], approve
            )
        # The last turn can use the remaining time even when no more turns are queued.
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
            # Tear down the container after completion, budget exhaustion, or an operator stop.
            sandbox.close()
        except (TimeoutError, OSError, SandboxError, KeyboardInterrupt) as exc:
            # A run is not a success if the host cannot confirm sandbox removal.
            recorder.add("cleanup_error", reason=str(exc) or "operator interrupted cleanup")
            status, reason = "error", "sandbox cleanup could not be confirmed"

    # Elapsed time includes cleanup. Derive it from the same clock used for the deadline.
    trace = {
        "status": status,
        "reason": reason,
        "steps": recorder.steps,
        "tool_calls": recorder.calls,
        "elapsed_seconds": round(time.monotonic() - started, 3),
    }
    # Keep the container name for correlation with Docker after the workspace is removed.
    if isinstance(sandbox, DockerSandbox) and sandbox.started:
        trace["sandbox_name"] = sandbox.name
    return trace
