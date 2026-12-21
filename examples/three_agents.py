#!/usr/bin/env python3
"""Demonstrate real AgentBox lifecycle and workspace isolation in one command."""

import argparse
import json
import shlex
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AGENTBOX = ROOT / "agentbox"
FIXTURES = ("alpha", "bravo", "charlie")
FILENAME = "same-name.txt"


def docker_names(*, running=False):
    # Ask Docker itself for the running or retained sandbox names.
    command = ["docker", "ps", "--filter", "label=io.agentbox.sandbox=true", "--format", "{{.Names}}"]
    if not running:
        command.append("--all")
    return set(subprocess.check_output(command, text=True, timeout=5).splitlines())


def write_task(directory, index, content):
    path = directory / f"agent-{index}.task.json"
    task = {
        "task": f"Read the notes for agent {index}",
        "workspace_files": {FILENAME: content},
        # This short pause makes the overlap visible before the scripted read.
        "script": [
            {"tool_call": {"name": "shell", "args": {
                "command": 'python3 -c "import time; time.sleep(5)"',
            }}},
            {"tool_call": {"name": "read_file", "args": {"path": FILENAME}}},
        ],
    }
    path.write_text(json.dumps(task, indent=2) + "\n", encoding="utf-8")
    return path


def stop_child(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def wait_for_overlap(baseline):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        observed = docker_names(running=True) - baseline
        if len(observed) >= len(FIXTURES):
            return observed
        time.sleep(0.1)
    raise RuntimeError("Docker did not show three overlapping sandboxes")


def run_demo(directory):
    baseline = docker_names()
    policy = directory / "policy.yaml"
    # JSON is also valid YAML. The demo only needs an interpreter and a file read.
    policy.write_text(json.dumps({
        "tools": {"allowed": ["shell", "read_file"], "shell": {"allowed_commands": ["python3"]}},
        "budget": {"max_tool_calls": 2, "max_seconds": 25},
    }, indent=2) + "\n", encoding="utf-8")

    trace_paths = []
    with ExitStack() as children:
        processes = []
        for index, content in enumerate(FIXTURES, start=1):
            task = write_task(directory, index, content)
            trace = directory / f"agent-{index}.trace.json"
            process = subprocess.Popen(
                [str(AGENTBOX), "run", "--task", str(task), "--policy", str(policy), "--out", str(trace)],
                cwd=ROOT, stdin=subprocess.DEVNULL, start_new_session=True,
            )
            # On an interrupted demo, clean up only CLI children this process created.
            children.callback(stop_child, process)
            processes.append(process)
            trace_paths.append(trace)

        print("Started three independent AgentBox CLI runs.", flush=True)
        observed = wait_for_overlap(baseline)
        print("Docker observed the overlap. Sending SIGTERM to agent 1 only.", flush=True)
        processes[0].terminate()
        for index, process in enumerate(processes, start=1):
            if process.wait(timeout=15) != 0:
                raise RuntimeError(f"agent {index} exited unsuccessfully")

    traces = [json.loads(path.read_text(encoding="utf-8")) for path in trace_paths]
    names = [trace.get("sandbox_name") for trace in traces]
    # Attribute the snapshot to these three exact runs, even if another run started nearby.
    if len(set(names)) != len(FIXTURES) or not set(names).issubset(observed):
        raise RuntimeError("the traces do not match three containers in the overlap snapshot")
    if traces[0]["status"] != "stopped":
        raise RuntimeError("agent 1 did not record an operator stop")

    for index, (trace, expected) in enumerate(zip(traces[1:], FIXTURES[1:]), start=2):
        result = trace["steps"][-1]
        if trace["status"] != "completed" or not result.get("ok") or result.get("result") != expected:
            raise RuntimeError(f"agent {index} did not return its own workspace contents")
    if set(names) & docker_names():
        raise RuntimeError("Docker still lists a demo sandbox after the runs exited")

    print("\nDocker confirmed these three containers were running together.")
    print(f"{'Agent':<8}{'Status':<12}{FILENAME:<17}Container")
    for index, (name, trace) in enumerate(zip(names, traces), start=1):
        content = "-" if index == 1 else trace["steps"][-1]["result"]
        print(f"{index:<8}{trace['status']:<12}{content:<17}{name}")
    print("\nDocker confirms zero demo containers remain.")
    review = [str(AGENTBOX), "review", "--trace", str(trace_paths[1])]
    print(f"\nPart C review of agent 2\n$ {shlex.join(review)}", flush=True)
    subprocess.run(review, cwd=ROOT, check=True, timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, help="write traces into this new directory")
    args = parser.parse_args()
    try:
        directory = args.out_dir.resolve() if args.out_dir else Path(tempfile.mkdtemp(prefix="agentbox-demo-"))
        if args.out_dir:
            directory.mkdir(parents=True)
        print(f"Demo traces will be saved in {directory}", flush=True)
        run_demo(directory)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"Demo failed: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Demo interrupted.", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
