import json
import os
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

    def docker_names(self):
        command = ["docker", "ps", "-a", "--filter", "label=io.agentbox.sandbox=true",
                   "--format", "{{.Names}}"]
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
            if len(self.docker_names() - baseline) >= 3:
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
        self.assertLess(trace["elapsed_seconds"], 9)
        self.assertEqual(self.docker_names(), baseline)

    @staticmethod
    def stop_process(process):
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
