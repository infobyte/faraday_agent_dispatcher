import asyncio
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from faraday_agent_dispatcher.cli import main as cli_main
from faraday_agent_dispatcher.dispatcher import Dispatcher

# The extra command keeps the shell from exec-ing the executor, as dash does for any command
EXECUTOR = "echo started; {python} -c '{code}'"
PRINT_PID = "import os, signal, sys, time; print(os.getpid(), flush=True); "


def executor(code):
    return SimpleNamespace(
        cmd=EXECUTOR.format(python=sys.executable, code=PRINT_PID + code),
        repo_executor=None,
        varenvs={},
        max_size=65536,
    )


def bare_dispatcher():
    # Running and terminating processes needs no config
    return Dispatcher.__new__(Dispatcher)


async def start(dispatcher, code):
    async with dispatcher.run_slot() as slot:
        process = await dispatcher.create_process(executor(code), {}, {}, slot)
    assert await process.stdout.readline() == b"started\n"
    pid = int(await process.stdout.readline())
    assert pid != process.pid
    return process, pid


def running(pid):
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except FileNotFoundError:
        return False
    return state != "Z"


async def wait_until_gone(pid, seconds=10):
    deadline = time.monotonic() + seconds
    while running(pid) and time.monotonic() < deadline:
        await asyncio.sleep(0.05)
    return not running(pid)


@pytest.mark.asyncio
async def test_terminating_reaches_the_executor_under_the_shell():
    dispatcher = bare_dispatcher()
    process, pid = await start(dispatcher, "time.sleep(60)")

    started = time.monotonic()
    await dispatcher.terminate_processes(timeout=30)

    assert await wait_until_gone(pid)
    # SIGTERM ends it, without waiting for the SIGKILL timeout
    assert time.monotonic() - started < 3
    await process.wait()


@pytest.mark.asyncio
async def test_executor_ignoring_sigterm_is_killed_after_the_timeout():
    dispatcher = bare_dispatcher()
    process, pid = await start(dispatcher, "signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)")

    await dispatcher.terminate_processes(timeout=0.5)

    assert await wait_until_gone(pid)
    await process.wait()


@pytest.mark.asyncio
async def test_executor_gets_the_grace_period_after_the_shell_dies(tmp_path):
    dispatcher = bare_dispatcher()
    marker = tmp_path / "cleaned"
    # Slower than the shell, which dies as soon as it gets SIGTERM
    cleanup = (
        "signal.signal(signal.SIGTERM, "
        f'lambda *args: (time.sleep(0.5), open("{marker}", "w").close(), sys.exit(0))); '
        "time.sleep(60)"
    )
    process, pid = await start(dispatcher, cleanup)

    await dispatcher.terminate_processes(timeout=10)

    assert marker.exists()
    assert await wait_until_gone(pid)
    await process.wait()


@pytest.mark.asyncio
async def test_disconnection_terminates_running_executors(monkeypatch):
    terminated = []

    class DisconnectedSio:
        def register_namespace(self, namespace):
            pass

        async def connect(self, uri):
            pass

        async def wait(self):
            # What sio.wait does once on_disconnect disconnects the client
            return

    class FakeDispatcher:
        host = "localhost"
        websocket_port = 5985
        api_ssl_enabled = False
        sigterm_received = False
        stopping = False

        def __init__(self, session, store=None):
            self.sio = DisconnectedSio()

        async def register(self, token, dispatcher_id):
            pass

        async def stop(self, reason):
            terminated.append(reason)

    monkeypatch.setattr(cli_main, "process_config_file", lambda *args, **kwargs: object())
    monkeypatch.setattr(cli_main, "Dispatcher", FakeDispatcher)

    assert await cli_main.main(None, cli_main.logging.get_logger(), None) == 1
    assert terminated == ["disconnected"]
