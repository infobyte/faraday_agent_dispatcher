"""
Plays Faraday for the agent lifecycle tests: a Socket.IO server that keeps each execution as Faraday does.
An execution starts with running None, run_status updates it, and a disconnection closes only the ones
it saw running.
"""

import asyncio
import json
import os
import sys

import socketio
from aiohttp import web

state_file, no_run = sys.argv[1], sys.argv[2] == "1"
server = socketio.AsyncServer(async_mode="aiohttp")
executions = {}
agent = {"sid": None}


def save():
    with open(state_file + ".tmp", "w") as f:
        json.dump({"joined": agent["sid"] is not None, "executions": executions}, f)
    os.replace(state_file + ".tmp", state_file)


async def run(sid, execution_id):
    executions[str(execution_id)] = {
        "running": None,
        "successful": None,
        "message": None,
        "closed_by": None,
        "statuses": [],
    }
    save()
    message = {"execution_ids": [execution_id], "workspaces": ["ws"], "executor": "custom", "args": {}}
    await server.emit("run", message, to=sid, namespace="/dispatcher")


async def join_agent(sid, data):
    agent["sid"] = sid
    save()
    if not no_run:
        await run(sid, 7)


async def run_status(sid, data):
    status = json.loads(data)
    for execution_id in status.get("execution_ids") or []:
        execution = executions[str(execution_id)]
        execution["statuses"].append(status)
        for key in ("running", "successful", "message"):
            if status.get(key) is not None:
                execution[key] = status[key]
        if status.get("running") is False and execution["closed_by"] is None:
            execution["closed_by"] = "agent"
            # A second run shows whether the first one freed its slot
            if os.environ.get("SECOND_RUN") and execution_id == 7:
                await run(sid, 8)
    save()


async def disconnect(sid):
    for execution in executions.values():
        if execution["running"] is True:
            execution.update(
                running=False,
                successful=False,
                closed_by="faraday_on_disconnect",
                message="Execution terminated due to agent disconnection.",
            )
    save()


async def end_connection(request):
    await server.disconnect(agent["sid"], namespace="/dispatcher")
    return web.Response()


async def main():
    server.on("join_agent", join_agent, namespace="/dispatcher")
    server.on("run_status", run_status, namespace="/dispatcher")
    server.on("disconnect", disconnect, namespace="/dispatcher")
    app = web.Application()
    server.attach(app)
    app.router.add_post("/end_connection", end_connection)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    save()
    print(site._server.sockets[0].getsockname()[1], flush=True)
    await asyncio.Event().wait()


asyncio.run(main())
