"""Command-line interface and atomic trace output."""

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path

import yaml

from .inputs import load_policy, load_task
from .redteam import run_redteam
from .review import review_trace
from .runtime import run


def write_json(path: Path, payload):
    # Output paths belong to the operator. Create missing parent directories here on the host.
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        # A sibling temporary file makes the final rename atomic on the same filesystem.
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent,
            prefix=".agentbox-", suffix=".tmp", delete=False,
        ) as stream:
            temporary = Path(stream.name)
            # Keep the trace readable and require numbers that strict JSON readers accept.
            json.dump(payload, stream, indent=2, allow_nan=False)
            stream.write("\n")
        # Readers see the complete new trace only after the file has been closed.
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            # After a successful rename the old temporary name no longer exists.
            temporary.unlink(missing_ok=True)


# The run path uses a trace-specific name for the shared JSON writer.
write_trace = write_json


def main(argv=None):
    # Start the wall clock before argument parsing and input loading.
    started = time.monotonic()
    parser = argparse.ArgumentParser(prog="agentbox")
    commands = parser.add_subparsers(dest="command", required=True)

    # The grader passes three host paths to the run command.
    runner = commands.add_parser("run", help="run a scripted task in an isolated workspace")
    runner.add_argument("--task", type=Path, required=True)
    runner.add_argument("--policy", type=Path, required=True)
    runner.add_argument("--out", type=Path, required=True)

    reviewer = commands.add_parser("review", help="read a saved trace without running tools")
    reviewer.add_argument("--trace", type=Path, required=True)

    redteam = commands.add_parser("redteam", help="run red-team attacks and verify host goals")
    redteam.add_argument("--dir", type=Path, required=True)
    redteam.add_argument("--out", type=Path, required=True)

    args = parser.parse_args(argv)

    if args.command == "review":
        try:
            print(review_trace(args.trace))
        except (OSError, ValueError, RecursionError) as exc:
            print(f"Cannot review trace: {json.dumps(str(exc))}", file=sys.stderr)
            return 1
        return 0

    if args.command == "redteam":
        if args.out.resolve() == args.dir.resolve():
            parser.error("--out must differ from --dir")
        try:
            results = run_redteam(args.dir)
            write_json(args.out, results)
        except (OSError, ValueError) as exc:
            print(f"Redteam failed: {exc}", file=sys.stderr)
            return 1
        except KeyboardInterrupt:
            print("Redteam interrupted.", file=sys.stderr)
            return 1
        return 0

    # Resolve aliases and symlinks before checking whether output would replace an input.
    if any(args.out.resolve() == source.resolve() for source in (args.task, args.policy)):
        parser.error("--out must differ from the task and policy input files")

    try:
        # Parse and validate the inputs before constructing a sandbox.
        policy = load_policy(args.policy)
        task = load_task(args.task)
    except (OSError, ValueError, OverflowError, RecursionError, yaml.YAMLError) as exc:
        # Bad inputs still get machine-readable output. No scripted step has run yet.
        trace = {"status": "error", "reason": str(exc), "steps": []}
    except KeyboardInterrupt:
        trace = {"status": "stopped", "reason": "operator interrupted input parsing", "steps": []}
    else:
        # Pass the original start time so startup and input loading share one budget.
        trace = run(task, policy, started)

    try:
        # Emit the result even for budget exhaustion, operator stops, and run-level errors.
        write_trace(args.out, trace)
    except OSError as exc:
        # If the destination is unwritable, stderr and the exit code carry the failure.
        print(f"Cannot write trace: {exc}", file=sys.stderr)
        return 1
    if trace["status"] == "error":
        # A failed tool can be part of a completed run. Only a run-level error exits 1 here.
        print(trace["reason"], file=sys.stderr)
        return 1
    return 0
