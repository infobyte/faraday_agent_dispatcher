"""
The agent's real main(), with hooks that hold its run in the phase under test until the test sends the
event. The executor writes its pid, so the test can tell whether it outlived the agent.
"""

import asyncio
import os
import sys
import tempfile
from pathlib import Path

import aiohttp
import socketio

from faraday_agent_dispatcher import dispatcher as dispatcher_module
from faraday_agent_dispatcher.cli import main as cli_main
from faraday_agent_dispatcher.config_store import YamlStore
from faraday_agent_dispatcher.dispatcher import Dispatcher
from faraday_agent_dispatcher.executor import Executor

port, phase, bulk_create, work = int(sys.argv[1]), sys.argv[2], sys.argv[3], Path(sys.argv[4])
HOLD_SECONDS = 1.5
reached = work / "reached"
pid_file = work / "executor.pid"
sleeping = (
    f"{sys.executable} -c 'import os, time; " f'open("{pid_file}", "w").write(str(os.getpid())); time.sleep(30)\''
)
commands = {
    # A result line, whose bulk_create is what fails in that case
    "running": f"echo '{{}}'; {sleeping}",
    "ending": "exit 0",
}
config = {
    "server": {
        "host": "127.0.0.1",
        "api_port": port,
        "websocket_port": port,
        "ssl": False,
        "ssl_ignore": False,
        "ssl_cert": "",
    },
    "tokens": {"agent": "a" * 64},
    "agent": {
        "agent_name": "lifecycle",
        "executors": {
            "custom": {
                "cmd": commands.get(phase, f"echo started; {sleeping}"),
                "max_size": 65536,
                "params": {},
                "varenvs": {},
            },
        },
    },
}
store = YamlStore(Path(tempfile.mkdtemp()) / "dispatcher.yaml")
store.save(config)


class BulkCreate:
    async def post(self, url, json=None, **kwargs):
        if phase == "ending":
            reached.touch()
            await asyncio.sleep(HOLD_SECONDS)
        if bulk_create == "fail":
            raise aiohttp.ClientConnectionError("Faraday unreachable")
        return type("Response", (), {"status": 201})()


async def register(self, *args, **kwargs):
    # Starting: registering with Faraday, before connecting
    if phase == "starting":
        reached.touch()
        await asyncio.sleep(HOLD_SECONDS)
    self.websocket_token = "websocket-token"


connect = socketio.AsyncClient.connect


async def holding_connect(self, *args, **kwargs):
    # Connecting: the handshake started but the connection doesn't exist yet, so there's nothing to disconnect
    reached.touch()
    await asyncio.sleep(HOLD_SECONDS)
    await connect(self, *args, **kwargs)


async def refresh_websocket_token(self):
    pass


async def holding_checks(self):
    reached.touch()
    await asyncio.sleep(HOLD_SECONDS)
    return True


spawn = asyncio.create_subprocess_shell


async def holding_spawn(*args, **kwargs):
    process = await spawn(*args, **kwargs)
    reached.touch()
    await asyncio.sleep(HOLD_SECONDS)
    return process


if phase == "connecting":
    socketio.AsyncClient.connect = holding_connect
if phase == "checking":
    Executor.check_cmds = holding_checks
if phase == "spawning":
    dispatcher_module.asyncio.create_subprocess_shell = holding_spawn
Dispatcher.register = register
Dispatcher.refresh_websocket_token = refresh_websocket_token
cli_main.process_config_file = lambda *args, **kwargs: store
dispatcher_init = Dispatcher.__init__


def init(self, session, *args, **kwargs):
    dispatcher_init(self, BulkCreate(), *args, **kwargs)


Dispatcher.__init__ = init
os.chdir(work)
sys.exit(asyncio.run(cli_main.main(None, cli_main.logging.get_logger(), None)))
