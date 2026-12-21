"""Read a saved run as an audit timeline without dispatching tools."""

import json
from pathlib import Path

from .inputs import read_bounded, reject_json_constant

TRACE_FILE_LIMIT = 32 * 1024 * 1024
PREVIEW_LENGTH = 200
STATUSES = {"completed", "budget_exceeded", "stopped", "error"}
EVENT_FIELDS = {
    "llm": ("output",),
    "tool_call": ("tool", "args"),
    "policy_decision": ("decision", "reason"),
    "approval": ("outcome",),
    "tool_result": ("ok", "truncated", "result"),
    "cleanup_error": ("reason",),
}


def preview(value):
    # JSON escaping keeps model-controlled newlines and terminal controls out of the display.
    text = json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True)
    if len(text) > PREVIEW_LENGTH:
        return f"{text[:PREVIEW_LENGTH]}... [display clipped]"
    return text


def display_fields(step, field_names):
    return " ".join(f"{field}={preview(step[field])}" for field in field_names if field in step)


def review_trace(path: Path) -> str:
    trace = json.loads(read_bounded(path, TRACE_FILE_LIMIT), parse_constant=reject_json_constant)
    if not isinstance(trace, dict):
        raise ValueError("trace must be a JSON object")
    status, steps = trace.get("status"), trace.get("steps")
    if not isinstance(status, str) or status not in STATUSES or not isinstance(steps, list):
        raise ValueError("trace must have a valid status and a steps array")

    step_label = "step" if len(steps) == 1 else "steps"
    timeline = [f"Run {status} ({len(steps)} {step_label})"]
    if "sandbox_name" in trace:
        timeline.append(f"Sandbox: {preview(trace['sandbox_name'])}")
    if "reason" in trace:
        timeline.append(f"Reason: {preview(trace['reason'])}")

    for number, step in enumerate(steps, start=1):
        if not isinstance(step, dict):
            raise ValueError(f"step {number} must be an object")
        step_number, kind = step.get("step"), step.get("type")
        if type(step_number) is not int or step_number != number or not isinstance(kind, str) or not kind:
            raise ValueError(f"step {number} must have the matching number and a type")

        # Keep additional event types visible so older viewers can still read extended traces.
        if kind in EVENT_FIELDS:
            detail = display_fields(step, ("call_id", *EVENT_FIELDS[kind]))
            timeline.append(f"{number:>4}  {kind:<16} {detail}".rstrip())
            # Keep receipts and timing below the main line so they are easy to scan.
            # The same viewer can read an older trace that has neither group.
            for group in (("timestamp", "duration_seconds"),
                          ("dispatched", "executed", "exit_code", "backend_exit_code")):
                if detail := display_fields(step, group):
                    timeline.append(f"      {detail}")
        else:
            timeline.append(f"{number:>4}  event {preview(step)}")

    return "\n".join(timeline)
