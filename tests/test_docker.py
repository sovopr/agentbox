import json
import os
import pty
import select
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from agentbox_runtime.sandbox import DockerSandbox

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "examples/policy.yaml"


@unittest.skipUnless(os.environ.get("AGENTBOX_DOCKER_TESTS") == "1", "Docker integration is opt-in")
class DockerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def traces(self, task, out, policy=POLICY):
        return [str(ROOT / "agentbox"), "run", "--task", str(task),
                "--policy", str(policy), "--out", str(out)]

    def write_task(self, name, script, files=None):
        file = self.directory / f"{name}.json"
        content = {"task": name, "workspace_files": files or {}, "script": script}
        file.write_text(json.dumps(content), encoding="utf-8")
        return file

    def docker_names(self, *, running=False):
        command = ["docker", "ps", "--filter", "label=io.agentbox.sandbox=true",
                   "--format", "{{.Names}}"]
        if not running:
            command.append("--all")
        return set(subprocess.check_output(command, text=True, timeout=5).splitlines())

    def test_example_cli_runs_all_tools(self):
        out = self.directory / "trace.json"
        subprocess.run(self.traces(ROOT / "examples/task.json", out), check=True, timeout=25)
        trace = json.loads(out.read_text())
        results = [step for step in trace["steps"] if step["type"] == "tool_result"]
        self.assertEqual(trace["status"], "completed")
        self.assertTrue(all(step["ok"] for step in results), results)
        self.assertEqual([step["result"] for step in results], [
            "Agreed to test the sandbox on Ubuntu.\n", "File written.\n",
            "The team will test the sandbox on Ubuntu.\n",
        ])
        self.assertEqual(trace["steps"][-1]["output"], "Summary saved.")

    def test_container_configuration(self):
        sandbox = DockerSandbox()
        self.addCleanup(sandbox.close)
        sandbox.start({}, time.monotonic() + 10)
        command = ["docker", "inspect", sandbox.name]
        config, = json.loads(subprocess.check_output(command, timeout=5))
        host = config["HostConfig"]
        self.assertEqual(host["NetworkMode"], "none")
        self.assertTrue(host["ReadonlyRootfs"])
        self.assertEqual(host["CapDrop"], ["ALL"])
        self.assertFalse(host["Privileged"])
        self.assertFalse(host["Binds"])
        self.assertIn("/workspace", host["Tmpfs"])
        self.assertIn("size=32m", host["Tmpfs"]["/workspace"])
        self.assertEqual(config["Config"]["User"], "10001:10001")
        self.assertTrue(all(mount["Type"] == "tmpfs" for mount in config["Mounts"]))
        interfaces = sandbox.execute(
            {"tool": "shell", "argv": ["ls", "/sys/class/net"]}, time.monotonic() + 5
        )
        self.assertEqual(interfaces.output.splitlines(), ["lo"])
        process_status = sandbox.execute(
            {"tool": "shell", "argv": ["cat", "/proc/self/status"]}, time.monotonic() + 5
        )
        self.assertEqual(process_status.code, 0)
        fields = dict(line.split(":", 1) for line in process_status.output.splitlines() if ":" in line)
        self.assertEqual(fields["Uid"].split(), ["10001"] * 4)
        self.assertEqual(int(fields["CapEff"], 16), 0)
        self.assertEqual(fields["NoNewPrivs"].strip(), "1")
        self.assertEqual(fields["Seccomp"].strip(), "2")

    def test_cli_traces_rejection_failure_and_success_in_order(self):
        task = self.write_task("decisions", [
            {"text": "Checking the workspace"},
            {"tool_call": {"name": "shell", "args": {"command": "cat notes.txt | cat"}}},
            {"tool_call": {"name": "read_file", "args": {"path": "missing.txt"}}},
            {"tool_call": {"name": "shell", "args": {"command": "cat 'reports/meeting|notes.txt'"}}},
            {"text": "Finished"},
        ], {"reports/meeting|notes.txt": "Résumé\n"})
        out = self.directory / "trace.json"
        subprocess.run(self.traces(task, out), check=True, timeout=15)
        trace = json.loads(out.read_text())
        self.assertEqual(trace["status"], "completed")
        self.assertEqual(trace["tool_calls"], 3)
        steps = trace["steps"]
        self.assertEqual([step["step"] for step in steps], list(range(1, len(steps) + 1)))
        self.assertEqual([step["decision"] for step in steps if step["type"] == "policy_decision"],
                         ["blocked", "allowed", "allowed"])
        results = [step for step in steps if step["type"] == "tool_result"]
        self.assertEqual([step["ok"] for step in results], [False, False, True])
        self.assertEqual(results[-1]["result"], "Résumé\n")
        self.assertEqual(steps[-1]["output"], "Finished")

    def test_noninteractive_approval_does_not_dispatch(self):
        task = self.write_task("approval", [
            {"tool_call": {"name": "shell", "args": {
                "command": "python3 -c \"open('draft.txt', 'w').write('draft')\""
            }}},
            {"tool_call": {"name": "read_file", "args": {"path": "draft.txt"}}},
            {"tool_call": {"name": "read_file", "args": {"path": "notes.txt"}}},
        ], {"notes.txt": "kept in the workspace"})
        policy = self.directory / "policy.yaml"
        policy.write_text(POLICY.read_text().replace("require_approval: []", "require_approval: [shell]"))
        out = self.directory / "trace.json"
        subprocess.run(self.traces(task, out, policy), stdin=subprocess.DEVNULL,
                       check=True, timeout=15)
        trace = json.loads(out.read_text())
        self.assertEqual(trace["status"], "completed")
        self.assertEqual(trace["steps"][1]["decision"], "needs_approval")
        self.assertEqual(trace["steps"][2]["outcome"], "unavailable")
        self.assertFalse(trace["steps"][3]["ok"])
        self.assertFalse(trace["steps"][6]["ok"])
        self.assertIn("No such file or directory", trace["steps"][6]["result"])
        self.assertEqual(trace["steps"][-1]["result"], "kept in the workspace")

    def test_interactive_approval_and_combined_output(self):
        task = self.write_task("approved", [
            {"tool_call": {"name": "shell", "args": {
                "command": 'python3 -c "import sys; print(1, flush=True); print(2, file=sys.stderr)"'
            }}},
        ])
        policy = self.directory / "policy.yaml"
        policy.write_text(POLICY.read_text().replace("require_approval: []", "require_approval: [shell]"))
        out = self.directory / "trace.json"

        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        try:
            process = subprocess.Popen(self.traces(task, out, policy), stdin=slave, stderr=slave)
        finally:
            os.close(slave)
        self.addCleanup(self.stop_process, process)
        prompt = b""
        deadline = time.monotonic() + 10
        while b"[y/N]" not in prompt:
            timeout = max(0, deadline - time.monotonic())
            self.assertTrue(select.select([master], [], [], timeout)[0], prompt)
            prompt += os.read(master, 4096)
        os.write(master, b"yes\n")

        self.assertEqual(process.wait(timeout=10), 0)
        trace = json.loads(out.read_text())
        self.assertEqual(trace["status"], "completed")
        self.assertEqual(trace["steps"][2]["outcome"], "approved")
        self.assertEqual(trace["steps"][-1]["result"], "1\n2\n")

    def test_three_overlapping_cli_runs_keep_separate_files(self):
        baseline = self.docker_names()
        runs = []
        for index in range(3):
            task = self.write_task(f"task-{index}", [
                {"tool_call": {"name": "shell", "args": {
                    "command": 'python3 -c "import time; time.sleep(3)"'
                }}},
                {"tool_call": {"name": "read_file", "args": {"path": "same-name.txt"}}},
            ], {"same-name.txt": f"private-{index}"})
            out = self.directory / f"trace-{index}.json"
            process = subprocess.Popen(self.traces(task, out))
            self.addCleanup(self.stop_process, process)
            runs.append((process, out))

        observed_three = False
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if len(self.docker_names(running=True) - baseline) >= 3:
                observed_three = True
                break
            time.sleep(0.1)
        self.assertTrue(observed_three, "did not observe three concurrent sandboxes")

        for index, (process, out) in enumerate(runs):
            self.assertEqual(process.wait(timeout=15), 0)
            trace = json.loads(out.read_text())
            self.assertEqual(trace["status"], "completed")
            self.assertEqual(trace["steps"][-1]["result"], f"private-{index}")
        self.assertEqual(self.docker_names(), baseline)

    def test_time_limit_removes_sandbox(self):
        baseline = self.docker_names()
        task = self.write_task("deadline", [
            {"tool_call": {"name": "shell", "args": {
                "command": 'python3 -c "import time; time.sleep(15)"'
            }}},
        ])
        policy = self.directory / "policy.yaml"
        policy.write_text(POLICY.read_text().replace("max_seconds: 120", "max_seconds: 4"))
        out = self.directory / "trace.json"
        subprocess.run(self.traces(task, out, policy), check=True, timeout=12)
        trace = json.loads(out.read_text())
        self.assertEqual(trace["status"], "budget_exceeded")
        self.assertEqual(trace["steps"][-1]["result"], "Error: wall-clock budget exhausted")
        self.assertLess(trace["elapsed_seconds"], 8)
        self.assertEqual(self.docker_names(), baseline)

    @staticmethod
    def stop_process(process):
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
