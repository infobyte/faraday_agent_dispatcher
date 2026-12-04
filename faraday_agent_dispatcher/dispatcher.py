# -*- coding: utf-8 -*-

# Copyright (C) 2019  Infobyte LLC (http://www.infobytesec.com/)

# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.

# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.

# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

import contextlib
import os
import signal
import ssl
import json

import aiohttp
import socketio
import asyncio
import time
from datetime import datetime
from pathlib import Path
from asyncio import Task
from typing import List, Dict
import sys
import websockets
from websockets.exceptions import ConnectionClosedError, ConnectionClosedOK
from aiohttp import ClientTimeout
from aiohttp.client_exceptions import (
    ClientResponseError,
    ClientConnectorError,
    ClientConnectorCertificateError,
    ClientConnectorSSLError,
)
import click
from faraday_agent_dispatcher.config_store import ConfigStore, YamlStore, load_config, persist_config
from faraday_agent_dispatcher.executor_registry import ExecutorConfigError, ExecutorRegistry
from faraday_agent_dispatcher.executor_helper import (
    StdErrLineProcessor,
    StdOutLineProcessor,
)
from faraday_agent_dispatcher.utils.control_values_utils import (
    control_dispatcher_id,
    control_registration_token,
)
from faraday_agent_dispatcher.utils.text_utils import Bcolors
from faraday_agent_dispatcher.utils.url_utils import api_url, websocket_url
import faraday_agent_dispatcher.logger as logging
from faraday_agent_dispatcher import config, __version__
from faraday_agent_dispatcher.config import (
    Sections,
    control_config,
)
from faraday_agent_dispatcher.utils.metadata_utils import (
    all_manifests,
    check_commands,
    executor_metadata,
    check_metadata,
)
from faraday_agent_dispatcher.cli.utils.model_load import set_repo_params
from faraday_agent_dispatcher.executor import Executor
from faraday_agent_parameters_types.utils import type_validate, get_manifests

logger = logging.get_logger()

# Checking every manifest's dependencies takes seconds, reconnections reuse the result
CAPABILITIES_CACHE_SECONDS = 600
# What's left in a killed executor's pipes is small, reading it can't take long
PIPES_DRAIN_SECONDS = 5
# On SIGTERM, how long the runs whose executors were ended have to send their final status
FINAL_STATUS_SECONDS = 5

logging.setup_logging()


class Dispatcher:
    class TaskLabels:
        CONNECTION_CHECK = "Connection check"
        EXECUTOR = "EXECUTOR"

    def __init__(self, session, config_path=None, *args, store: ConfigStore = None, **kwargs):
        self.store = store or YamlStore(config_path)
        load_config(self.store)
        self.update_executors()
        try:
            control_config()
        except ValueError as e:
            logger.error(e)
            raise e
        self.host = config.instance[Sections.SERVER]["host"]
        self.api_port = config.instance[Sections.SERVER]["api_port"]
        self.websocket_port = config.instance[Sections.SERVER]["websocket_port"]
        self.agent_token = (
            config.instance[Sections.TOKENS].get("agent") if Sections.TOKENS in config.instance else None
        )
        self.agent_name = config.instance[Sections.AGENT]["agent_name"]
        # control_config accepts a null description, Faraday's registration doesn't
        self.description = config.instance[Sections.AGENT].get("description") or ""
        self.session = session
        self.websocket = None
        self.websocket_token = None
        self.registry = ExecutorRegistry(self.store)
        self.executors: Dict[str, Executor] = self.registry.build_executors()
        self.capabilities_task = None
        self._available_executors = None
        self._available_executors_at = 0.0
        self.ws_ssl_enabled = self.api_ssl_enabled = config.instance[Sections.SERVER].get("ssl", False)
        # engineio would take SIGINT and drop the connection without close(): the runs wouldn't report
        self.sio = socketio.AsyncClient(handle_sigint=False)
        ssl_cert_path = config.instance[Sections.SERVER].get("ssl_cert", None)
        ssl_ignore = config.instance[Sections.SERVER].get("ssl_ignore", False)
        if not Path(ssl_cert_path).exists():
            raise ValueError(f"SSL cert does not exist in path {ssl_cert_path}")
        if self.api_ssl_enabled:
            logger.info("api_ssl is enabled")
            if ssl_cert_path:
                ssl_cert_context = ssl.create_default_context(cafile=ssl_cert_path)
                self.api_kwargs = {"ssl": ssl_cert_context}
                self.ws_kwargs = {"ssl": ssl_cert_context}
                connector = aiohttp.TCPConnector(ssl=ssl_cert_context)
                http_session = aiohttp.ClientSession(connector=connector)
                self.sio = socketio.AsyncClient(http_session=http_session, handle_sigint=False)
            else:
                if ssl_ignore or "HTTPS_PROXY" in os.environ:
                    logger.info(f"ssl_ignore config is {ssl_ignore}")
                    if "HTTPS_PROXY" in os.environ:
                        logger.info("HTTPS_PROXY variable found in environment")
                    ignore_ssl_context = ssl.create_default_context()
                    ignore_ssl_context.check_hostname = False
                    ignore_ssl_context.verify_mode = ssl.CERT_NONE
                    self.api_kwargs = {"ssl": ignore_ssl_context}
                    self.ws_kwargs = {"ssl": ignore_ssl_context}
                    connector = aiohttp.TCPConnector(ssl=ignore_ssl_context)
                    http_session = aiohttp.ClientSession(connector=connector)
                    self.sio = socketio.AsyncClient(http_session=http_session, handle_sigint=False)
                else:
                    self.api_kwargs: Dict[str, object] = {}
                    self.ws_kwargs: Dict[str, object] = {}
        else:
            self.api_kwargs: Dict[str, object] = {}
            self.ws_kwargs: Dict[str, object] = {}
        self.executor_tasks: Dict[str, List[Task]] = {
            Dispatcher.TaskLabels.EXECUTOR: [],
            Dispatcher.TaskLabels.CONNECTION_CHECK: [],
        }
        self.sigterm_received = False
        # Set by stop(), on a signal or when main ends: runs that didn't spawn their executor yet are rejected
        self.stopping = False

    async def reset_websocket_token(self):
        # I'm built so I ask for websocket token
        headers = {"Authorization": f"Agent {self.agent_token}"}
        websocket_token_response = await self.session.post(
            api_url(
                self.host,
                self.api_port,
                postfix="/_api/v3/agent_websocket_token",
                secure=self.api_ssl_enabled,
            ),
            headers=headers,
            **self.api_kwargs,
        )

        websocket_token_json = await websocket_token_response.json()
        return websocket_token_json["token"]

    async def refresh_websocket_token(self):
        """Faraday only accepts a websocket token in join_agent for 60 seconds"""
        try:
            self.websocket_token = await self.reset_websocket_token()
        except Exception as e:
            logger.warning("Could not refresh the websocket token, using the previous one", exc_info=e)

    def join_agent_payload(self) -> dict:
        manifests = get_manifests()
        payload = {
            "action": "JOIN_AGENT",
            "token": self.websocket_token,
            "executors": [
                {
                    "executor_name": executor.name,
                    "args": executor.params,
                    "website": executor.website,
                    "category": (
                        (
                            [manifests.get(executor.repo_name, {}).get("category")]
                            if not isinstance(manifests.get(executor.repo_name, {}).get("category", []), list)
                            else manifests.get(executor.repo_name, {}).get("category", [])
                        )
                        if executor.repo_name is not None
                        else []
                    ),
                    "tool": executor.repo_name if executor.repo_name is not None else "",
                    # Disabled executors are still announced: Faraday deletes the missing ones,
                    # together with their schedules and executions
                    "enabled": executor.enabled,
                    # Only the names, the values never leave the agent
                    "varenvs_set": sorted(executor.varenvs),
                }
                for executor in self.executors.values()
            ],
        }
        if self.registry.remote_config_enabled:
            # remote_config_read: executor_config with action "read"
            payload["features"] = ["remote_config", "remote_config_read"]
        return payload

    async def announce_executors(self):
        """Faraday syncs the agent's executors with each join_agent"""
        await self.refresh_websocket_token()
        await self.sio.emit("join_agent", self.join_agent_payload(), namespace="/dispatcher")

    async def apply_executor_config(self, request) -> dict:
        request_id = request.get("request_id") if isinstance(request, dict) else None
        if isinstance(request, dict) and request.get("action") == "read":
            # Changes nothing, so there is nothing to announce
            try:
                message, varenvs = self.registry.read(request)
            except ExecutorConfigError as e:
                logger.warning(f"executor_config request {request_id} rejected: {e}")
                return {"request_id": request_id, "successful": False, "message": str(e)}
            return {"request_id": request_id, "successful": True, "message": message, "varenvs": varenvs}
        try:
            message = await self.registry.apply(request)
        except ExecutorConfigError as e:
            logger.warning(f"executor_config request {request_id} rejected: {e}")
            return {"request_id": request_id, "successful": False, "message": str(e)}
        # Running executions keep the Executor they started with
        self.executors = self.registry.build_executors()
        try:
            await self.announce_executors()
        except Exception as e:
            logger.warning("Could not announce the executors, they will be on the next connection", exc_info=e)
        return {"request_id": request_id, "successful": True, "message": message}

    async def capabilities_payload(self) -> dict:
        """
        Which executors this agent's host can run, so Faraday only offers those. Faraday
        serves the manifests itself (GET /_api/v3/agents/get_manifests).
        """
        return {
            "version": __version__,
            "executors": await self.available_executors(),
        }

    async def available_executors(self) -> List[dict]:
        now = time.monotonic()
        if self._available_executors is None or now - self._available_executors_at > CAPABILITIES_CACHE_SECONDS:
            executors = []
            # One by one, to avoid spawning every check command at once
            for name, metadata in sorted(all_manifests().items()):
                available = check_metadata(metadata) and await check_commands(metadata, verbose=False)
                executors.append({"repo_name": name, "available": available})
            self._available_executors = executors
            self._available_executors_at = now
        return self._available_executors

    async def register(self, registration_token=None, dispatcher_id=None):
        """
        With dispatcher_id, Faraday gives this dispatcher the agent created in
        its wizard instead of a new one. It's only used to register.
        """
        registering = self.agent_token is None or registration_token is not None
        if registering and dispatcher_id is not None:
            # Before any request, so a bad id isn't hidden by a connection error
            try:
                control_dispatcher_id("dispatcher id", dispatcher_id)
            except ValueError as ex:
                print(f"{Bcolors.FAIL}{ex.args[0]}")
                logger.error(ex.args[0])
                exit(1)

        if not await self.check_connection():
            exit(1)

        if not registering and dispatcher_id is not None:
            logger.warning("Already registered, ignoring the dispatcher id. Pass --token to register again")

        if registering:
            try:
                control_registration_token("token", registration_token)
            except ValueError as ex:
                print(f"{Bcolors.FAIL}{ex.args[0]}")
                logger.error(ex.args[0])
                exit(1)

            token_registration_url = api_url(
                self.host,
                self.api_port,
                postfix="/_api/v3/agents",
                secure=self.api_ssl_enabled,
            )
            logger.info(f"token_registration_url: {token_registration_url}")
            try:
                registration = {
                    "token": registration_token,
                    "name": self.agent_name,
                    "description": self.description,
                }
                if dispatcher_id is not None:
                    registration["dispatcher_id"] = dispatcher_id
                token_response = await self.session.post(
                    token_registration_url,
                    json=registration,
                    # The 400 body explains why the registration was rejected
                    raise_for_status=False,
                    **self.api_kwargs,
                )
                if token_response.status == 400:
                    await self.registration_rejected(token_response)
                    exit(1)
                token_response.raise_for_status()
                token = await token_response.json()
                self.agent_token = token["token"]
                if Sections.TOKENS not in config.instance:
                    config.instance[Sections.TOKENS] = {}
                config.instance[Sections.TOKENS]["agent"] = self.agent_token
                self.keep_registered_agent(token)
                persist_config(self.store)
            except ClientResponseError as e:
                if e.status == 404:
                    logger.error("404 HTTP ERROR received: Can't connect to the server")
                elif e.status == 401:
                    logger.error(
                        "Invalid registration token, please reset and retry. "
                        "If the error persist, you should try to edit the "
                        "registration token with the wizard command "
                        "`faraday-dispatcher config-wizard`\nHint: "
                        "If the faraday version is not the expected this"
                        "could fail, check "
                        "https://github.com/infobyte/faraday_agent_dispatcher"
                        "/blob/master/RELEASE.md"
                    )
                else:
                    logger.info(f"Unexpected error: {e}")
                logger.debug(msg="Exception raised", exc_info=e)
                exit(1)
            except ClientConnectorError as e:
                logger.debug(msg="Connection con error failed", exc_info=e)
                logger.error("Can connect to server")

        try:
            self.websocket_token = await self.reset_websocket_token()
            logger.info("Registered successfully")
        except ClientResponseError as e:
            if e.status == 402:
                error_msg = "Unauthorized. Is your license expired or invalid?"
            else:
                error_msg = (
                    "Invalid agent token, please reset and retry. If "
                    "the error persist, you should remove the agent "
                    "token with the wizard command `faraday-dispatcher "
                    "config-wizard`"
                )
            logger.error(error_msg)
            self.agent_token = None
            logger.debug(msg="Exception raised", exc_info=e)
            exit(1)

    def keep_registered_agent(self, agent: dict):
        """A claimed agent keeps the name and description given in Faraday's wizard"""
        name = agent.get("name")
        if isinstance(name, str) and name.strip():
            self.agent_name = config.instance[Sections.AGENT]["agent_name"] = name
        description = agent.get("description")
        if isinstance(description, str):
            self.description = config.instance[Sections.AGENT]["description"] = description

    @staticmethod
    async def registration_rejected(response):
        try:
            body = await response.json(content_type=None)
        except (ValueError, aiohttp.ClientError):
            body = None
        if not isinstance(body, dict):
            body = {}
        message = body.get("message")
        if not message:
            message = "Faraday rejected the registration"
            # Faraday's schema validation errors, e.g. {"messages": {"json": {"name": [...]}}}
            if body.get("messages"):
                message = f"{message}: {body['messages']}"
        if body.get("code") == "unknown_dispatcher_id":
            message = (
                f"{message}. A dispatcher id can only be used once, "
                "generate a new command with Faraday's agent wizard"
            )
        print(f"{Bcolors.FAIL}{message}{Bcolors.ENDC}")
        logger.error(message)

    async def connect(self):
        if not self.websocket_token:
            return

        connected_data = json.dumps(
            {
                "action": "JOIN_AGENT",
                "token": self.websocket_token,
                "executors": [
                    {"executor_name": executor.name, "args": executor.params} for executor in self.executors.values()
                ],
            }
        )
        async with websockets.connect(
            websocket_url(
                self.host,
                self.websocket_port,
                postfix="/websockets",
                secure=self.ws_ssl_enabled,
            ),
            **self.ws_kwargs,
        ) as websocket:
            await websocket.send(connected_data)

            logger.info("Connection to Faraday server succeeded")
            self.websocket = websocket

            # This line can we called from outside (in main)
            await self.run_await()

    async def run_await(self):
        while True:
            try:
                data = await self.websocket.recv()
                executor_task = asyncio.create_task(self.run_once(data))
                self.executor_tasks[Dispatcher.TaskLabels.EXECUTOR].append(executor_task)
            except ConnectionClosedError:
                logger.info("The connection unexpectedly")
                break
            except ConnectionClosedOK as e:
                if e.reason:
                    logger.info(f"The server ended connection: {e.reason}")
                break

    async def run_once(self, data: str = None):
        with self.tracking_run():
            await self._run_once(data)

    async def _run_once(self, data: str = None):
        # Each RUN runs in its own task, so its ids can't be kept in the dispatcher
        execution_ids = None
        executor = None
        try:
            logger.info(f"Parsing data: {data}")
            data_dict = json.loads(data)
            if "action" not in data_dict:
                logger.info("Data not contains action to do")
                await self.websocket.send(
                    json.dumps({"error": "'action' key is mandatory" " in this websocket connection"})
                )
                return

            # `RUN` is the ONLY SUPPORTED COMMAND FOR NOW
            if data_dict["action"] not in ["RUN"]:
                logger.info("Unrecognized action")
                await self.websocket.send(
                    json.dumps({f"{data_dict['action']}_RESPONSE": "Error: " "Unrecognized " "action"})
                )
                return

            if "execution_ids" not in data_dict:
                logger.info("Data not contains execution id")
                await self.websocket.send(
                    json.dumps({"error": "'execution_ids' key is mandatory" " in this " "websocket connection"})
                )
                return
            execution_ids = data_dict["execution_ids"]
            if "workspaces" not in data_dict:
                logger.info("Data not contains workspaces list")
                await self.websocket.send(
                    json.dumps({"error": "'workspaces' key is mandatory in this " "websocket connection"})
                )
                return
            workspaces_selected = data_dict["workspaces"]

            if data_dict["action"] == "RUN":
                if "executor" not in data_dict:
                    logger.error("No executor selected")
                    await self.websocket.send(
                        json.dumps(
                            {
                                "action": "RUN_STATUS",
                                "execution_ids": execution_ids,
                                "running": False,
                                "message": "No executor selected to " f"{self.agent_name} agent",
                            }
                        )
                    )
                    return

                if data_dict["executor"] not in self.executors:
                    logger.error("The selected executor not exists")
                    await self.websocket.send(
                        json.dumps(
                            {
                                "action": "RUN_STATUS",
                                "execution_ids": execution_ids,
                                "executor_name": data_dict["executor"],
                                "running": False,
                                "message": "The selected executor "
                                f"{data_dict['executor']} not exists in "
                                f"{self.agent_name} agent",
                            }
                        )
                    )
                    return

                executor = self.executors[data_dict["executor"]]

                params = list(executor.params.keys()).copy()
                passed_params = data_dict["args"] if "args" in data_dict else {}

                all_accepted = all(
                    [
                        any([param in passed_param for param in params])  # Control any available param  # was passed
                        for passed_param in passed_params
                        # For all passed params
                    ]
                )
                if not all_accepted:
                    logger.error(f"Unexpected argument passed to {executor.name}" f" executor")
                    await self.websocket.send(
                        json.dumps(
                            {
                                "action": "RUN_STATUS",
                                "execution_ids": execution_ids,
                                "executor_name": executor.name,
                                "running": False,
                                "message": "Unexpected argument(s) passed to "
                                f"{executor.name} executor from "
                                f"{self.agent_name} agent",
                            }
                        )
                    )
                mandatory_full = all(
                    [
                        not executor.params[param]["mandatory"]  # All params is not mandatory
                        or any([param in passed_param for passed_param in passed_params])  # Or was passed
                        for param in params
                    ]
                )
                if not mandatory_full:
                    logger.error(f"Mandatory argument not passed " f"to {executor.name} executor")
                    await self.websocket.send(
                        json.dumps(
                            {
                                "action": "RUN_STATUS",
                                "execution_ids": execution_ids,
                                "executor_name": executor.name,
                                "running": False,
                                "message": f"Mandatory argument(s) "
                                f"not passed to "
                                f"{executor.name} executor from "
                                f"{self.agent_name} agent",
                            }
                        )
                    )

                # VALIDATE
                errors = dict()
                for param in passed_params:
                    param_errors = type_validate(executor.params[param]["type"], passed_params[param])
                    if param_errors:
                        errors[param] = ",".join(param_errors["data"])
                        logger.error(
                            f'Validation error on parameter "{param}", of type'
                            f' "{executor.params[param]["type"]}":'
                            f" {errors[param]}"
                        )

                if errors:
                    error_msg = "Validation error:"
                    for param in errors:
                        error_msg += (
                            f"\n{param} = {passed_params[param]} " f"did not validate correctly: {errors[param]}"
                        )
                    logger.error(error_msg)
                    await self.websocket.send(
                        json.dumps(
                            {
                                "action": "RUN_STATUS",
                                "execution_ids": execution_ids,
                                "executor_name": executor.name,
                                "running": False,
                                "message": error_msg,
                            }
                        )
                    )
                    return

                if mandatory_full and all_accepted:
                    # Taken before the dependency checks, which also spawn processes
                    async with self.run_slot() as slot:
                        if not await executor.check_cmds():
                            # The function logs why cant run
                            return
                        running_msg = f"Running {executor.name} executor from " f"{self.agent_name} agent"
                        logger.info(f"Running {executor.name} executor")

                        #                TODO move all checks to another function
                        plugin_args = data_dict.get("plugin_args", {})
                        process = await self.create_process(executor, passed_params, plugin_args, slot)
                        start_date = datetime.utcnow()
                        command_json = {
                            "tool": self.agent_name,
                            "command": executor.name,
                            "user": "",
                            "hostname": "",
                            "params": ", ".join([f"{key}={value}" for (key, value) in passed_params.items()]),
                            "import_source": "agent",
                            "start_date": start_date.isoformat(),
                        }
                        tasks = [
                            StdOutLineProcessor(
                                process,
                                self.session,
                                execution_ids,
                                workspaces_selected,
                                self.api_ssl_enabled,
                                self.api_kwargs,
                                command_json,
                                start_date,
                            ).process_f(),
                            StdErrLineProcessor(process).process_f(),
                        ]
                        await self.websocket.send(
                            json.dumps(
                                {
                                    "action": "RUN_STATUS",
                                    "execution_ids": execution_ids,
                                    "executor_name": executor.name,
                                    "running": True,
                                    "message": running_msg,
                                }
                            )
                        )
                        await read_output(*tasks)
                        await process.communicate()
                        if process.returncode is None:
                            logger.error(f"Executor {executor.name} finished but returncode is None")
                            await self.websocket.send(
                                json.dumps(
                                    {
                                        "action": "RUN_STATUS",
                                        "execution_ids": execution_ids,
                                        "executor_name": executor.name,
                                        "running": False,
                                        "successful": False,
                                        "message": f"Executor {executor.name} from {self.agent_name} failed: "
                                        f"process returncode is None",
                                    }
                                )
                            )
                            return
                        if process.returncode == 0:
                            logger.info(f"Executor {executor.name} finished successfully")
                            await self.websocket.send(
                                json.dumps(
                                    {
                                        "action": "RUN_STATUS",
                                        "execution_ids": execution_ids,
                                        "executor_name": executor.name,
                                        "successful": True,
                                        "message": f"Executor "
                                        f"{executor.name} from "
                                        f"{self.agent_name} finished "
                                        "successfully",
                                    }
                                )
                            )
                        else:
                            logger.warning(
                                f"Executor {executor.name} finished with exit code" f" {process.returncode}"
                            )
                            await self.websocket.send(
                                json.dumps(
                                    {
                                        "action": "RUN_STATUS",
                                        "execution_ids": execution_ids,
                                        "executor_name": executor.name,
                                        "successful": False,
                                        "message": f"Executor {executor.name} " f"from {self.agent_name} failed",
                                    }
                                )
                            )
        except Dispatcher.AgentBusyError as e:
            logger.warning(f"Executor {executor.name} not started: {e}")
            await self.websocket.send(
                json.dumps(
                    {
                        "action": "RUN_STATUS",
                        "execution_ids": execution_ids,
                        "executor_name": executor.name,
                        "running": False,
                        "successful": False,
                        "message": str(e),
                    }
                )
            )
        except Exception as e:
            logger.error(f"Exception occurred {e}")
            await self.websocket.send(
                json.dumps(
                    {
                        "action": "RUN_STATUS",
                        "execution_ids": execution_ids,
                        "executor_name": getattr(executor, "name", None),
                        "successful": False,
                        "message": f"Executor {getattr(executor, 'name', None)} from {self.agent_name} failed",
                    }
                )
            )

    class AgentBusyError(Exception):
        pass

    def run_slot(self) -> "RunSlot":
        return RunSlot(self)

    @contextlib.contextmanager
    def tracking_run(self):
        """
        The whole handler, not only while it holds a slot: a run rejected because the agent is stopping
        must send that before stop() disconnects
        """
        self._run_state()
        task = asyncio.current_task()
        self._run_tasks.add(task)
        try:
            yield
        finally:
            self._run_tasks.discard(task)

    def _run_state(self):
        if not hasattr(self, "_run_semaphore"):
            try:
                limit = int(os.environ.get("DISPATCHER_MAX_CONCURRENT_RUNS", 10))
            except ValueError:
                limit = 10
            self._run_semaphore = asyncio.Semaphore(max(limit, 1))
            self._processes = set()
            # The handlers of the runs in progress: stop() waits for them to send their final status
            self._run_tasks = set()
        return self._run_semaphore, self._processes

    @staticmethod
    async def _release_when_done(process, semaphore, processes):
        try:
            await process.wait()
        finally:
            processes.discard(process)
            semaphore.release()

    async def create_process(self, executor: Executor, args: dict, plugin_args: dict, slot: "RunSlot"):
        env = os.environ.copy()
        # Executor Variables
        if isinstance(args, dict):
            for k in args:
                # This should allow to correctly get lists from environment with json.loads
                if isinstance(args[k], list):
                    env[f"EXECUTOR_CONFIG_{k.upper()}"] = json.dumps(args[k])
                else:
                    env[f"EXECUTOR_CONFIG_{k.upper()}"] = str(args[k])
        else:
            logger.error("Args from data received has a not supported type")
            raise ValueError("Args from data received has a not supported type")
        # Plugins Variables
        for pa in plugin_args:
            if isinstance(plugin_args.get(pa), list):
                env[f"AGENT_CONFIG_{pa.upper()}"] = ",".join(plugin_args.get(pa))
            elif plugin_args.get(pa):
                env[f"AGENT_CONFIG_{pa.upper()}"] = str(plugin_args.get(pa))
        # Executor Defaults
        for varenv, value in executor.varenvs.items():
            env[f"{varenv.upper()}"] = str(value) if (isinstance(value, int) or isinstance(value, float)) else value
        command = executor.cmd
        if command.endswith(".py") and executor.repo_executor:
            command = f"{sys.executable} {command}"
        _, processes = self._run_state()
        # The run took its slot before the stop, but close() already ended the executors it knew of
        self._reject_if_stopping()
        process = await asyncio.create_subprocess_shell(
            command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            limit=executor.max_size,
            # If the config is not set, use async.io default
            # dash doesn't exec the command, so the executor is the shell's child: its own
            # process group lets terminate_processes reach both
            start_new_session=True,
        )
        # From here on the process holds the slot until it ends
        slot.process = process
        processes.add(process)
        asyncio.ensure_future(self._release_when_done(process, slot.semaphore, processes))
        # A stop during the spawn missed this process: the slot ends it on the way out
        self._reject_if_stopping()
        return process

    def _reject_if_stopping(self):
        if getattr(self, "stopping", False):
            raise Dispatcher.AgentBusyError("agent stopping")

    @staticmethod
    def _signal_group(pgid, sig) -> bool:
        """False once the group has no processes left"""
        try:
            os.killpg(pgid, sig)
        except (ProcessLookupError, PermissionError):
            return False
        return True

    async def terminate_processes(self, timeout=5, processes=None):
        if processes is None:
            processes = getattr(self, "_processes", None) or ()
        # Each run is a session whose id is the shell's pid
        groups = [process.pid for process in processes]
        groups = [pgid for pgid in groups if self._signal_group(pgid, signal.SIGTERM)]
        # The shell dies right away, the executor gets the grace period to stop
        deadline = time.monotonic() + timeout
        while groups and time.monotonic() < deadline:
            await asyncio.sleep(0.1)
            groups = [pgid for pgid in groups if self._signal_group(pgid, 0)]
        for pgid in groups:
            self._signal_group(pgid, signal.SIGKILL)

    async def close(self, signal):
        """SIGTERM and SIGINT: a requested stop, the agent exits with 0"""
        self.sigterm_received = True
        await self.stop(f"{signal} received")

    async def stop(self, reason: str):
        self.stopping = True
        if self.websocket and self.websocket.open:
            await self.websocket.send(
                json.dumps(
                    {
                        "action": "LEAVE_AGENT",
                        "token": self.websocket_token,
                        "reason": reason,
                    }
                )
            )
            for task in self.executor_tasks[Dispatcher.TaskLabels.EXECUTOR]:
                task.cancel()
            await self.websocket.close(code=1000, reason=reason)
        await self.terminate_processes()
        self._run_state()
        if self._run_tasks:
            await asyncio.wait(list(self._run_tasks), timeout=FINAL_STATUS_SECONDS)
        for task in self.executor_tasks[Dispatcher.TaskLabels.CONNECTION_CHECK]:
            task.cancel()
        if self.capabilities_task:
            self.capabilities_task.cancel()
        # main waits on the Socket.IO connection: until it ends, the agent stays up accepting runs
        if getattr(self.sio, "connected", False):
            await self.sio.disconnect()
        await asyncio.sleep(0.25)

    async def check_connection(self):
        server_url = api_url(
            self.host,
            self.api_port,
            postfix="/_api/config",
            secure=self.api_ssl_enabled,
        )
        logger.debug(f"Validating server connection with {server_url}")
        try:
            kwargs = self.api_kwargs.copy()
            if "DISPATCHER_TEST" in os.environ and os.environ["DISPATCHER_TEST"] == "True":
                kwargs["timeout"] = ClientTimeout(total=1)
            # > The below code allows this get to be canceled,
            # > But breaks only ours Gitlab CI tests (local OK)
            # check_connection_task = asyncio.create_task(
            #    self.session.get(server_url, **kwargs)
            # )
            # self.executor_tasks[Dispatcher.TaskLabels.CONNECTION_CHECK].\
            #    append(check_connection_task)
            # await check_connection_task
            await self.session.get(server_url, **kwargs)

        except (ClientConnectorCertificateError, ClientConnectorSSLError) as e:
            logger.debug("Invalid SSL Certificate", exc_info=e)
            print(
                f"{Bcolors.FAIL}Invalid SSL Certificate, use "
                "`faraday-dispatcher config-wizard` and check the "
                "certificate configuration"
            )
            return False
        except ClientConnectorError as e:
            logger.error("Can not connect to Faraday server")
            logger.debug("Connect failed traceback", exc_info=e)
            return False
        except asyncio.TimeoutError as e:
            logger.error("Faraday server timed-out. " "TIP: Check ssl configuration")
            logger.debug("Timeout error. Check ssl", exc_info=e)
            return False
        except asyncio.CancelledError:
            logger.info("User sent close signal")
            return False
        return True

    @staticmethod
    def update_executors():
        executors = config.instance.get(Sections.AGENT, {}).get("executors")
        if isinstance(executors, dict):
            for executor_name, executor_data in executors.items():
                repo_name = executor_data.get("repo_name")
                metadata = executor_metadata(repo_name)
                if metadata:
                    if not check_metadata(metadata):
                        click.secho(
                            f"Invalid manifest for: {executor_name}",
                            fg="yellow",
                        )
                    set_repo_params(executor_name, metadata)
                    for env_varb in metadata.get("environment_variables"):
                        if env_varb not in executor_data.get("varenvs"):
                            logger.warning(
                                f"{Bcolors.WARNING}The enviroment variable"
                                f" {env_varb} of executor {repo_name}"
                                f" is not defined in config file."
                                f"{Bcolors.ENDC}"
                            )


class RunSlot:
    """
    One of the agent's concurrent runs, from its dependency checks until its executor ends. Once
    created, the executor's process holds it; a failure after that ends the process, or it would
    keep the slot with nobody reading its output.
    """

    def __init__(self, dispatcher: Dispatcher):
        self.dispatcher = dispatcher
        self.semaphore = None
        self.process = None

    async def __aenter__(self):
        self.dispatcher._reject_if_stopping()
        semaphore, _ = self.dispatcher._run_state()
        if semaphore.locked():
            raise Dispatcher.AgentBusyError("agent busy")
        await semaphore.acquire()
        self.semaphore = semaphore
        return self

    async def __aexit__(self, exc_type, exc, tb):
        await self._leave(exc_type)
        return False

    async def _leave(self, exc_type):
        if self.process is None:
            self.semaphore.release()
        elif exc_type is not None:
            await self.dispatcher.terminate_processes(processes=[self.process])
            # The slot is released by process.wait(), which only returns once its pipes are read to
            # the end: a reader paused on a full buffer would hold it after the process died
            try:
                await asyncio.wait_for(self.process.communicate(), timeout=PIPES_DRAIN_SECONDS)
            except Exception as e:
                logger.warning("Could not read the output of a failed run to the end", exc_info=e)


async def read_output(*readers):
    """If a reader fails, the other one stops too, so a failed run can drain the pipes"""
    tasks = [asyncio.ensure_future(reader) for reader in readers]
    try:
        await asyncio.gather(*tasks)
    except BaseException:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise


class DispatcherNamespace(socketio.AsyncClientNamespace):
    def __init__(self, dispatcher=None, namespace=""):
        self.dispatcher = dispatcher
        super().__init__(namespace=namespace)

    async def on_connect(self):
        if self.dispatcher.stopping:
            # Stopped during the handshake: joining would make Faraday send it runs
            return
        # A reconnection can happen long after the registration, the token would be expired
        await self.dispatcher.refresh_websocket_token()
        await self.emit("join_agent", self.dispatcher.join_agent_payload())
        if self.dispatcher.registry.remote_config_enabled:
            # A flapping connection must not pile up scans
            if self.dispatcher.capabilities_task:
                self.dispatcher.capabilities_task.cancel()
            self.dispatcher.capabilities_task = asyncio.create_task(self.send_capabilities())

    async def send_capabilities(self):
        try:
            await self.emit("agent_capabilities", await self.dispatcher.capabilities_payload())
        except Exception as e:
            logger.warning("Could not send the agent capabilities", exc_info=e)

    async def on_executor_config(self, data):
        status = await self.dispatcher.apply_executor_config(data)
        await self.emit("executor_config_status", status)

    async def on_disconnect(self, *args, **kwargs):
        # A disconnection already under way (close() on SIGTERM, Faraday ending the namespace) calls this too.
        # Disconnecting again empties engineio's send queue before its write loop reads the close, and
        # sio.wait(), which keeps the agent up, would hang until the ping timeout
        if self.client.eio.state != "connected":
            return
        await self.disconnect()

    async def emit_run_status(self, execution_ids, executor_name, message, running=False, successful=False):
        try:
            await self._emit_run_status(execution_ids, executor_name, message, running, successful)
        except socketio.exceptions.BadNamespaceError:
            # Faraday closes the executions it saw running when the agent disconnects
            logger.warning(f"Not connected, the status of executions {execution_ids} was not sent: {message}")

    async def _emit_run_status(self, execution_ids, executor_name, message, running, successful):
        await self.emit(
            "run_status",
            json.dumps(
                {
                    "action": "RUN_STATUS",
                    "execution_ids": execution_ids,
                    "executor_name": executor_name,
                    "running": running,
                    "successful": successful,
                    "message": message,
                }
            ),
        )

    async def on_run(self, data):
        # Socket.IO runs each event in its own task, so a run can't keep its ids in the dispatcher
        execution_ids = data.get("execution_ids")
        executor_name = data.get("executor")
        agent_name = self.dispatcher.agent_name
        with self.dispatcher.tracking_run():
            try:
                await self.run_executor(data, execution_ids)
            except Dispatcher.AgentBusyError as e:
                logger.warning(f"Executor {executor_name} not started: {e}")
                await self.emit_run_status(execution_ids, executor_name, str(e))
            except Exception as e:
                logger.error(f"Executor {executor_name} failed: {e}")
                logger.debug("Run failed traceback", exc_info=e)
                # Without a final status the execution stays running in Faraday
                await self.emit_run_status(
                    execution_ids, executor_name, f"Executor {executor_name} from {agent_name} failed"
                )

    async def run_executor(self, data, execution_ids):
        workspaces_selected = data["workspaces"]
        agent_name = self.dispatcher.agent_name
        if "executor" not in data:
            logger.error("No executor selected")
            await self.emit_run_status(execution_ids, None, f"Error: No executor selected to {agent_name} agent")
            return
        if data["executor"] not in self.dispatcher.executors:
            logger.error("The selected executor not exists")
            await self.emit_run_status(
                execution_ids,
                data["executor"],
                f"Error: The selected executor {data['executor']} not exists in {agent_name} agent",
            )
            return

        executor = self.dispatcher.executors[data["executor"]]

        if not executor.enabled:
            logger.error(f"The selected executor {executor.name} is disabled")
            await self.emit_run_status(
                execution_ids,
                executor.name,
                f"Error: The executor {executor.name} is disabled in {agent_name} agent",
            )
            return

        params = list(executor.params.keys()).copy()
        passed_params = data["args"] if "args" in data else {}

        all_accepted = all(
            [
                any([param in passed_param for param in params])  # Control any available param  # was passed
                for passed_param in passed_params
                # For all passed params
            ]
        )
        if not all_accepted:
            logger.error(f"Unexpected argument passed to {executor.name}" f" executor")
            await self.emit_run_status(
                execution_ids,
                executor.name,
                f"Error: Unexpected argument(s) passed to {executor.name} executor from {agent_name} agent",
            )
            return
        mandatory_full = all(
            [
                not executor.params[param]["mandatory"]  # All params is not mandatory
                or any([param in passed_param for passed_param in passed_params])  # Or was passed
                for param in params
            ]
        )
        if not mandatory_full:
            logger.error(f"Mandatory argument not passed " f"to {executor.name} executor")
            await self.emit_run_status(
                execution_ids,
                executor.name,
                f"Error: Mandatory argument(s) not passed to {executor.name} executor from {agent_name} agent",
            )
            return

        # VALIDATE
        errors = dict()
        for param in passed_params:
            param_errors = type_validate(executor.params[param]["type"], passed_params[param])
            if param_errors:
                errors[param] = ",".join(param_errors["data"])
                logger.error(
                    f'Validation error on parameter "{param}", of type'
                    f' "{executor.params[param]["type"]}":'
                    f" {errors[param]}"
                )

        if errors:
            error_msg = "Validation error:"
            for param in errors:
                error_msg += f"\n{param} = {passed_params[param]} " f"did not validate correctly: {errors[param]}"
            logger.error(error_msg)
            await self.emit_run_status(execution_ids, executor.name, error_msg)
            return

        # Taken before the dependency checks, which also spawn processes
        async with self.dispatcher.run_slot() as slot:
            # Running from now on: if the connection is lost before the executor starts, Faraday's
            # disconnect handler closes the executions it saw running, not the ones still pending
            await self.emit_run_status(
                execution_ids,
                executor.name,
                f"Executor {executor.name} from {agent_name} accepted, checking its dependencies",
                running=True,
                successful=None,
            )
            if not await executor.check_cmds():
                # check_cmds logs why it can't run
                await self.emit_run_status(
                    execution_ids,
                    executor.name,
                    f"Error: Missing dependencies to run {executor.name} executor in {agent_name} agent",
                )
                return

            plugin_args = data.get("plugin_args", {})
            # Before "started running": a busy agent rejects the run without starting it
            process = await self.dispatcher.create_process(executor, passed_params, plugin_args, slot)
            logger.info(f"Running {executor.name} executor")
            await self.emit_run_status(
                execution_ids,
                executor.name,
                f"Executor {executor.name} from {agent_name} started running",
                running=True,
                successful=None,  # Not determined yet
            )

            start_date = datetime.utcnow()
            command_json = {
                "tool": agent_name,
                "command": executor.name,
                "user": "",
                "hostname": "",
                "params": ", ".join([f"{key}={value}" for (key, value) in passed_params.items()]),
                "import_source": "agent",
                "start_date": start_date.isoformat(),
            }
            tasks = [
                StdOutLineProcessor(
                    process,
                    self.dispatcher.session,
                    execution_ids,
                    workspaces_selected,
                    self.dispatcher.api_ssl_enabled,
                    self.dispatcher.api_kwargs,
                    command_json,
                    start_date,
                ).process_f(),
                StdErrLineProcessor(process).process_f(),
            ]
            await read_output(*tasks)
            await process.communicate()
            if process.returncode is None:
                logger.error(f"Executor {executor.name} finished but returncode is None")
                await self.emit_run_status(
                    execution_ids,
                    executor.name,
                    f"Executor {executor.name} from {agent_name} failed: process returncode is None",
                )
            elif process.returncode == 0:
                logger.info(f"Executor {executor.name} finished successfully")
                await self.emit_run_status(
                    execution_ids,
                    executor.name,
                    f"Executor {executor.name} from {agent_name} finished successfully",
                    successful=True,
                )
            else:
                logger.warning(f"Executor {executor.name} finished with exit code" f" {process.returncode}")
                await self.emit_run_status(
                    execution_ids,
                    executor.name,
                    f"Executor {executor.name} from {agent_name} failed with exit code {process.returncode}",
                )
