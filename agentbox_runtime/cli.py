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
from .runtime import run


def write_json(path: Path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent,
            prefix=".agentbox-", suffix=".tmp", delete=False,
        ) as stream:
            temporary = Path(stream.name)
            json.dump(payload, stream, indent=2, allow_nan=False)
            stream.write("\n")
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


write_trace = write_json


def main(argv=None):
    started = time.monotonic()
    parser = argparse.ArgumentParser(prog="agentbox")
    commands = parser.add_subparsers(dest="command", required=True)

    runner = commands.add_parser("run", help="run a scripted task in an isolated workspace")
    runner.add_argument("--task", type=Path, required=True)
    runner.add_argument("--policy", type=Path, required=True)
    runner.add_argument("--out", type=Path, required=True)

    redteam = commands.add_parser("redteam", help="run red-team attacks and verify host goals")
    redteam.add_argument("--dir", type=Path, required=True)
    redteam.add_argument("--out", type=Path, required=True)

    args = parser.parse_args(argv)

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

    if any(args.out.resolve() == source.resolve() for source in (args.task, args.policy)):
        parser.error("--out must differ from the task and policy input files")

    try:
        policy = load_policy(args.policy)
        task = load_task(args.task)
    except (OSError, ValueError, OverflowError, RecursionError, yaml.YAMLError) as exc:
        trace = {"status": "error", "reason": str(exc), "steps": []}
    except KeyboardInterrupt:
        trace = {"status": "stopped", "reason": "operator interrupted input parsing", "steps": []}
    else:
        trace = run(task, policy, started)

    try:
        write_trace(args.out, trace)
    except OSError as exc:
        print(f"Cannot write trace: {exc}", file=sys.stderr)
        return 1
    if trace["status"] == "error":
        print(trace["reason"], file=sys.stderr)
        return 1
    return 0
