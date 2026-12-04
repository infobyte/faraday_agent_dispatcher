import asyncio
import os
import signal
from types import SimpleNamespace

import pytest

from faraday_agent_dispatcher import dispatcher as dispatcher_module
from faraday_agent_dispatcher.dispatcher import Dispatcher


def sleeping_executor():
    return SimpleNamespace(cmd="sleep 30", repo_executor=None, varenvs={}, max_size=65536)


def bare_dispatcher():
    # Running processes needs no config
    return Dispatcher.__new__(Dispatcher)


@pytest.mark.parametrize("value, limit", [(None, 10), ("3", 3), ("not a number", 10), ("0", 1), ("-5", 1)])
def test_limit_from_the_environment(monkeypatch, value, limit):
    if value is None:
        monkeypatch.delenv("DISPATCHER_MAX_CONCURRENT_RUNS", raising=False)
    else:
        monkeypatch.setenv("DISPATCHER_MAX_CONCURRENT_RUNS", value)

    semaphore, _ = bare_dispatcher()._run_state()

    assert semaphore._value == limit


@pytest.mark.asyncio
async def test_runs_over_the_limit_are_rejected_until_one_ends(monkeypatch):
    monkeypatch.setenv("DISPATCHER_MAX_CONCURRENT_RUNS", "2")
    dispatcher = bare_dispatcher()
    try:
        first = await dispatcher.create_process(sleeping_executor(), {}, {})
        await dispatcher.create_process(sleeping_executor(), {}, {})

        with pytest.raises(Dispatcher.AgentBusyError):
            await dispatcher.create_process(sleeping_executor(), {}, {})

        # The whole group: killing only the shell leaves sleep holding the pipes
        os.killpg(first.pid, signal.SIGKILL)
        await first.wait()
        # The slot is released by the task waiting on the process
        for _ in range(100):
            if not dispatcher._run_state()[0].locked():
                break
            await asyncio.sleep(0.01)

        await dispatcher.create_process(sleeping_executor(), {}, {})
    finally:
        await dispatcher.terminate_processes(timeout=5)


@pytest.mark.asyncio
async def test_failed_spawn_frees_its_slot(monkeypatch):
    monkeypatch.setenv("DISPATCHER_MAX_CONCURRENT_RUNS", "1")
    dispatcher = bare_dispatcher()
    spawn = asyncio.create_subprocess_shell

    async def broken_spawn(*args, **kwargs):
        raise OSError("fork failed")

    monkeypatch.setattr(dispatcher_module.asyncio, "create_subprocess_shell", broken_spawn)
    with pytest.raises(OSError):
        await dispatcher.create_process(sleeping_executor(), {}, {})
    monkeypatch.setattr(dispatcher_module.asyncio, "create_subprocess_shell", spawn)

    try:
        await dispatcher.create_process(sleeping_executor(), {}, {})
    finally:
        await dispatcher.terminate_processes(timeout=5)
