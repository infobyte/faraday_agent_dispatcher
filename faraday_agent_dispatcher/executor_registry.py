# Copyright (C) 2026  Infobyte LLC (http://www.infobytesec.com/)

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
"""
Runtime changes to the executors, requested by Faraday with `executor_config`.

While the dispatcher runs, this registry is the only writer of the executors
section: every change is validated, persisted through the config store and then
applied to the in-memory executors.
"""

import asyncio
from copy import deepcopy
from typing import Dict, Optional, Tuple

from faraday_agent_dispatcher import config
from faraday_agent_dispatcher.config import Sections
from faraday_agent_dispatcher.config_store import ConfigStore, persist_config
from faraday_agent_dispatcher.executor import INVALID_NAME_CHARACTERS, Executor
from faraday_agent_dispatcher.logger import get_logger
from faraday_agent_dispatcher.utils.control_values_utils import parse_bool
from faraday_agent_dispatcher.utils.metadata_utils import (
    check_commands,
    check_metadata,
    executor_metadata,
    non_sensitive_environment_variables,
)

logger = get_logger()

# Same buffer size the config wizard sets for new executors
DEFAULT_MAX_SIZE = 314572800

VARENV_VALUE_TYPES = (str, int, float, bool)


class ExecutorConfigError(ValueError):
    """A rejected executor_config request, the message is sent back to Faraday"""


class ExecutorRegistry:
    ACTIONS = ("create", "update", "delete", "read")

    def __init__(self, store: ConfigStore):
        self.store = store
        self._lock = asyncio.Lock()

    @property
    def remote_config_enabled(self) -> bool:
        # Opt-in: before this, Faraday could only run the executors configured locally
        return parse_bool("remote_config", config.instance.get(Sections.AGENT, {}).get("remote_config", False))

    @staticmethod
    def _executors_config() -> Dict:
        agent = config.instance.setdefault(Sections.AGENT, {})
        if not isinstance(agent.get(Sections.EXECUTORS), dict):
            agent[Sections.EXECUTORS] = {}
        return agent[Sections.EXECUTORS]

    def build_executors(self) -> Dict[str, Executor]:
        return {name: Executor(name, data) for name, data in self._executors_config().items()}

    def _check_request(self, request: Dict, actions: Tuple[str, ...]) -> Tuple[str, str]:
        """The request's action and executor name"""
        if not self.remote_config_enabled:
            raise ExecutorConfigError("Remote configuration is disabled in this agent")
        if not isinstance(request, dict):
            raise ExecutorConfigError("Invalid executor_config request")
        action = request.get("action")
        if action not in actions:
            raise ExecutorConfigError(f"Unknown action {action}, expected one of {', '.join(self.ACTIONS)}")
        name = request.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ExecutorConfigError("Executor name is mandatory")
        return action, name.strip()

    def read(self, request: Dict) -> Tuple[str, Dict]:
        """
        The values of the executor's non-sensitive environment variables, the
        ones its manifest explicitly marks as such. Nothing is changed.
        """
        _, name = self._check_request(request, ("read",))
        executors = self._executors_config()
        if name not in executors:
            raise ExecutorConfigError(f"Executor {name} does not exist")
        executor_data = executors[name]
        # Custom command executors have no manifest, so all their variables are sensitive
        metadata = executor_metadata(executor_data.get("repo_name")) if executor_data.get("repo_executor") else None
        allowed = non_sensitive_environment_variables(metadata) if metadata else set()
        varenvs = executor_data.get(Sections.EXECUTOR_VARENVS) or {}
        return f"Executor {name} read", {key: value for key, value in varenvs.items() if key in allowed}

    async def apply(self, request: Dict) -> str:
        """Apply a request and persist it, returning a message for Faraday"""
        action, name = self._check_request(request, ("create", "update", "delete"))

        async with self._lock:
            executors = self._executors_config()
            previous = deepcopy(executors)
            if action == "create":
                message = await self._create(executors, name, request)
            elif action == "update":
                message = self._update(executors, name, request)
            else:
                message = self._delete(executors, name)
            try:
                persist_config(self.store)
            except Exception as e:
                executors.clear()
                executors.update(previous)
                logger.error(f"Could not save the configuration in {self.store.location}", exc_info=e)
                raise ExecutorConfigError(f"Could not save the configuration: {e}") from e
        logger.info(message)
        return message

    async def _create(self, executors: Dict, name: str, request: Dict) -> str:
        if name in executors:
            raise ExecutorConfigError(f"Executor {name} already exists")
        invalid_characters = [character for character in INVALID_NAME_CHARACTERS if character in name]
        if invalid_characters:
            raise ExecutorConfigError(f"Executor names can't contain {' '.join(invalid_characters)}")
        if "cmd" in request:
            raise ExecutorConfigError("Custom command executors can only be configured locally, with the wizard")
        repo_name = request.get("repo_name")
        metadata = executor_metadata(repo_name) if isinstance(repo_name, str) else None
        if not metadata or not check_metadata(metadata):
            raise ExecutorConfigError(f"Unknown executor {repo_name}")
        if not await check_commands(metadata):
            raise ExecutorConfigError(f"Missing dependencies for {repo_name} in this agent's host")

        executor_data = {
            "repo_executor": metadata["repo_executor"],
            "repo_name": metadata.get("name", repo_name),
            "max_size": DEFAULT_MAX_SIZE,
            Sections.EXECUTOR_PARAMS: deepcopy(metadata["arguments"]),
            Sections.EXECUTOR_VARENVS: {},
            "enabled": self._enabled(request, default=True),
        }
        self._merge_varenvs(executor_data, request.get("varenvs"), metadata)
        self._validate(name, executor_data)
        executors[name] = executor_data
        return f"Executor {name} ({repo_name}) created"

    def _update(self, executors: Dict, name: str, request: Dict) -> str:
        if name not in executors:
            raise ExecutorConfigError(f"Executor {name} does not exist")
        executor_data = deepcopy(executors[name])
        metadata = executor_metadata(executor_data.get("repo_name")) if executor_data.get("repo_executor") else None
        if request.get("varenvs") is not None:
            if metadata is None:
                raise ExecutorConfigError(
                    f"Executor {name} is a custom command executor, only enabled can be changed remotely"
                )
            self._merge_varenvs(executor_data, request["varenvs"], metadata)
        if "enabled" in request:
            executor_data["enabled"] = self._enabled(request)
        self._validate(name, executor_data)
        executors[name] = executor_data
        return f"Executor {name} updated"

    @staticmethod
    def _delete(executors: Dict, name: str) -> str:
        if name not in executors:
            raise ExecutorConfigError(f"Executor {name} does not exist")
        executors.pop(name)
        return f"Executor {name} deleted"

    @staticmethod
    def _enabled(request: Dict, default: Optional[bool] = None) -> bool:
        value = request.get("enabled", default)
        if not isinstance(value, bool):
            raise ExecutorConfigError("enabled must be a boolean")
        return value

    @staticmethod
    def _merge_varenvs(executor_data: Dict, varenvs: Optional[Dict], metadata: Dict):
        """
        Only the environment variables declared by the manifest are accepted, any
        other (e.g. PATH or LD_PRELOAD) would let Faraday change what the executor runs.
        A None value removes the variable.
        """
        if varenvs is None:
            return
        if not isinstance(varenvs, dict):
            raise ExecutorConfigError("varenvs must be a dictionary")
        allowed = set(metadata.get("environment_variables", []))
        unknown = sorted(set(varenvs) - allowed)
        if unknown:
            raise ExecutorConfigError(
                f"Unknown environment variables for {metadata.get('name')}: {', '.join(unknown)}"
            )
        current = executor_data.setdefault(Sections.EXECUTOR_VARENVS, {})
        for key, value in varenvs.items():
            if value is None:
                current.pop(key, None)
            elif isinstance(value, VARENV_VALUE_TYPES):
                current[key] = value
            else:
                raise ExecutorConfigError(f"Environment variable {key} must be a string or a number")

    @staticmethod
    def _validate(name: str, executor_data: Dict):
        try:
            Executor(name, executor_data)
        except ValueError as e:
            raise ExecutorConfigError(f"Invalid executor {name}: {e}") from e
