"""
What a run and the agent do on each event (SIGTERM, SIGINT, Faraday ending the connection, a network drop,
a failed bulk_create) in each phase of the run, end to end: the agent's real main() in its own process,
against a Socket.IO server that keeps the executions as Faraday does.

The rules:
- A stop the agent controls (SIGTERM, SIGINT) closes every execution with its real result, and exits with 0,
  also while the agent starts: it doesn't stay up serving
- A lost connection leaves no execution pending in Faraday (it closes the ones it saw running), and the
  agent exits with 1 so its supervisor restarts it
- No executor outlives the agent
- A failed bulk_create ends its run as failed and frees its slot for the next one
"""

import json
import os
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

HARNESS = Path(__file__).parent / "agent_lifecycle"
PHASES = ["idle", "checking", "spawning", "running", "ending"]


class Cell:
    def __init__(self, event, phase, tmp_path):
        self.event, self.phase, self.work = event, phase, tmp_path
        self.state = tmp_path / "faraday.json"
        self.processes = []

    def start(self, script, *args, env=None):
        process = subprocess.Popen(
            [sys.executable, str(HARNESS / script), *map(str, args)],
            stdout=subprocess.PIPE,
            stderr=open(self.work / f"{script}.log", "w"),
            env=env,
            text=True,
        )
        self.processes.append(process)
        return process

    def faraday(self):
        try:
            return json.loads(self.state.read_text())
        except (FileNotFoundError, ValueError):
            return {"joined": False, "executions": {}}

    def execution(self, execution_id=7):
        return self.faraday()["executions"].get(str(execution_id))

    def wait_for(self, condition, timeout=15):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if condition():
                return
            time.sleep(0.05)
        raise AssertionError(f"Timed out in {self.event} / {self.phase}, Faraday saw {self.faraday()}")

    def started_running(self):
        statuses = (self.execution() or {}).get("statuses", [])
        return any("started running" in (status.get("message") or "") for status in statuses)

    def executor_alive(self):
        pid_file = self.work / "executor.pid"
        if not pid_file.exists():
            return False
        stat = Path(f"/proc/{pid_file.read_text()}/stat")
        try:
            return stat.read_text().rsplit(")", 1)[1].split()[0] != "Z"
        except FileNotFoundError:
            return False

    def run(self):
        env = dict(os.environ)
        if self.event == "BULK_CREATE_FAILS":
            env.update(SECOND_RUN="1", DISPATCHER_MAX_CONCURRENT_RUNS="1")
        faraday = self.start("fake_faraday.py", self.state, "1" if self.phase == "idle" else "0", env=env)
        faraday_port = int(faraday.stdout.readline())
        network = self.start("network_proxy.py", faraday_port)
        agent_port = int(network.stdout.readline())
        bulk_create = "fail" if self.event == "BULK_CREATE_FAILS" else "ok"
        self.agent = self.start("lifecycle_agent.py", agent_port, self.phase, bulk_create, self.work, env=env)

        if self.phase == "idle":
            self.wait_for(lambda: self.faraday()["joined"])
        elif self.phase == "running":
            self.wait_for(self.started_running)
            time.sleep(0.3)
        else:
            self.wait_for((self.work / "reached").exists)

        if self.event in ("SIGTERM", "SIGINT"):
            self.agent.send_signal(getattr(signal, self.event))
        elif self.event == "FARADAY_ENDS_CONNECTION":
            urllib.request.urlopen(
                urllib.request.Request(f"http://127.0.0.1:{faraday_port}/end_connection", method="POST")
            )
        elif self.event == "NETWORK_DROPS":
            network.kill()

    def stop(self):
        for process in self.processes:
            if process.poll() is None:
                process.kill()
            process.wait()
            if process.stdout:
                process.stdout.close()
        if self.executor_alive():
            os.kill(int((self.work / "executor.pid").read_text()), signal.SIGKILL)


@pytest.fixture
def cell(request, tmp_path):
    event, phase = request.param
    cell = Cell(event, phase, tmp_path)
    yield cell
    cell.stop()


def cells(events, phases):
    return [(event, phase) for event in events for phase in phases]


def assert_agent_exits(cell, code):
    try:
        assert cell.agent.wait(15) == code, (cell.work / "lifecycle_agent.py.log").read_text()[-3000:]
    except subprocess.TimeoutExpired:
        raise AssertionError(f"The agent is still up after {cell.event} in {cell.phase}")
    time.sleep(0.5)
    assert not cell.executor_alive(), "The executor outlived the agent"


@pytest.mark.parametrize("cell", cells(["SIGTERM", "SIGINT"], PHASES), indirect=True, ids=str)
def test_requested_stop_closes_every_execution_with_its_result(cell):
    cell.run()

    assert_agent_exits(cell, 0)
    execution = cell.execution()
    if cell.phase == "idle":
        assert execution is None
        return
    assert execution["closed_by"] == "agent", execution
    if cell.phase in ("checking", "spawning"):
        # The executor wasn't started, or was ended right after: it never ran
        assert execution["message"] == "agent stopping"
        assert not any("started running" in status["message"] for status in execution["statuses"])
    elif cell.phase == "running":
        assert execution["successful"] is False
        assert "exit code" in execution["message"]
    else:
        assert execution["successful"] is True


@pytest.mark.parametrize("cell", cells(["SIGTERM", "SIGINT"], ["starting", "connecting"]), indirect=True, ids=str)
def test_requested_stop_while_starting_exits_without_serving(cell):
    cell.run()

    assert_agent_exits(cell, 0)
    # Stopped before the connection existed: it never joins, so Faraday never sees it online nor sends it runs
    assert not cell.faraday()["joined"]
    assert cell.execution() is None


@pytest.mark.parametrize("cell", cells(["FARADAY_ENDS_CONNECTION", "NETWORK_DROPS"], PHASES), indirect=True, ids=str)
def test_lost_connection_leaves_no_execution_pending(cell):
    cell.run()

    assert_agent_exits(cell, 1)
    execution = cell.execution()
    if cell.phase == "idle":
        assert execution is None
        return
    # The agent can't report anymore: Faraday closes it because the agent said it was running
    assert execution["running"] is False, execution
    assert execution["closed_by"] is not None


@pytest.mark.parametrize("cell", cells(["BULK_CREATE_FAILS"], ["running", "ending"]), indirect=True, ids=str)
def test_failed_bulk_create_ends_the_run_and_frees_its_slot(cell):
    cell.run()

    cell.wait_for(lambda: (cell.execution(8) or {}).get("statuses"))
    first, second = cell.execution(7), cell.execution(8)
    assert first["closed_by"] == "agent"
    assert first["successful"] is False
    # With a limit of one run, the second one only starts once the first executor ended and freed the slot
    assert second["statuses"][0]["message"] != "agent busy", second
