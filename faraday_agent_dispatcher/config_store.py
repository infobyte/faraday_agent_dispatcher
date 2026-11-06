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
Storage backends for the dispatcher configuration.

Every backend loads and saves the same dict shape used by `config.instance`
(server / tokens / agent sections, with the executors under the agent section).
"""

import json
import os
import sqlite3
from abc import ABC, abstractmethod
from contextlib import closing
from pathlib import Path
from typing import Dict, Optional

from faraday_agent_dispatcher import config
from faraday_agent_dispatcher.config import Sections
from faraday_agent_dispatcher.logger import get_logger

logger = get_logger()


def _dumps(value) -> str:
    # yaml loads unquoted values like 2024-01-01 as dates, store them as text
    return json.dumps(value, default=str)


class ConfigStore(ABC):
    @abstractmethod
    def load(self) -> Dict:
        """Return the whole configuration"""

    @abstractmethod
    def save(self, data: Dict):
        """Replace the whole configuration"""

    @property
    @abstractmethod
    def location(self) -> str:
        """Human readable location, used in messages"""


class YamlStore(ConfigStore):
    def __init__(self, path: Path):
        self.path = Path(path)

    def load(self) -> Dict:
        return config.read_yaml_config(self.path)

    def save(self, data: Dict):
        config.write_yaml_config(self.path, data)

    @property
    def location(self) -> str:
        return str(self.path)


class SqliteStore(ConfigStore):
    """
    Loading an empty database returns `import_from` (a yaml config path), or the
    example config if that file does not exist, without writing it: the database
    is only written by `save` and `import_config`. The yaml file is never
    modified, so it can be used again by running without the database.
    """

    SCHEMA_VERSION = 1

    def __init__(self, path: Path, import_from: Optional[Path] = None):
        self.path = Path(path).expanduser()
        self.import_from = Path(import_from) if import_from else None

    @property
    def location(self) -> str:
        return str(self.path)

    def _connect(self) -> sqlite3.Connection:
        if not self.path.exists():
            # Create it readable only by the owner, it holds tokens and executor secrets
            os.close(os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600))
        conn = sqlite3.connect(str(self.path))
        self._migrate(conn)
        return conn

    def _migrate(self, conn: sqlite3.Connection):
        (version,) = conn.execute("PRAGMA user_version").fetchone()
        if version > self.SCHEMA_VERSION:
            raise ValueError(
                f"The database {self.path} was created by a newer dispatcher "
                f"(schema version {version}), please upgrade the dispatcher"
            )
        if version == self.SCHEMA_VERSION:
            # Nothing to write, so a read-only database can still be loaded
            return
        # sqlite3 does not open a transaction for DDL statements, open it explicitly
        # so a failed migration leaves the database as it was
        with conn:
            conn.execute("BEGIN")
            if version < 1:
                conn.execute("CREATE TABLE IF NOT EXISTS settings (section TEXT PRIMARY KEY, options TEXT NOT NULL)")
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS executors ("
                    " name TEXT PRIMARY KEY,"
                    " position INTEGER NOT NULL,"
                    " config TEXT NOT NULL,"
                    " params TEXT NOT NULL,"
                    " varenvs TEXT NOT NULL)"
                )
            conn.execute(f"PRAGMA user_version = {self.SCHEMA_VERSION}")

    @staticmethod
    def _is_empty(conn: sqlite3.Connection) -> bool:
        (count,) = conn.execute("SELECT COUNT(*) FROM settings").fetchone()
        return count == 0

    def is_empty(self) -> bool:
        with closing(self._connect()) as conn:
            return self._is_empty(conn)

    def load(self) -> Dict:
        with closing(self._connect()) as conn:
            if self._is_empty(conn):
                return self._initial_config()
            return self._load(conn)

    def import_config(self):
        """Save the initial config into an empty database, later changes to the yaml file are ignored"""
        with closing(self._connect()) as conn:
            if self._is_empty(conn):
                self._save(conn, self._initial_config())

    def _initial_config(self) -> Dict:
        if self.import_from and config.yaml_config_exists(self.import_from):
            logger.info(f"Importing the configuration from {self.import_from} into {self.path}")
            return config.read_yaml_config(self.import_from)
        logger.info(f"Initializing {self.path} with the default configuration")
        return config.read_example_config()

    @staticmethod
    def _load(conn: sqlite3.Connection) -> Dict:
        data: Dict = {}
        for section, options in conn.execute("SELECT section, options FROM settings"):
            data[section] = json.loads(options)
        executors = data.setdefault(Sections.AGENT, {}).setdefault(Sections.EXECUTORS, {})
        for name, executor_config, params, varenvs in conn.execute(
            "SELECT name, config, params, varenvs FROM executors ORDER BY position"
        ):
            executor = json.loads(executor_config)
            executor[Sections.EXECUTOR_PARAMS] = json.loads(params)
            executor[Sections.EXECUTOR_VARENVS] = json.loads(varenvs)
            executors[name] = executor
        # Same migrations as a yaml config, for databases imported by an older dispatcher
        return config.update_config(data)

    def save(self, data: Dict):
        with closing(self._connect()) as conn:
            self._save(conn, data)

    @staticmethod
    def _save(conn: sqlite3.Connection, data: Dict):
        settings = []
        executors = []
        for section, options in data.items():
            if not isinstance(options, dict):
                raise ValueError(f"{section} section must be a dictionary")
            if section == Sections.AGENT:
                # The executors have their own table
                options = {key: value for key, value in options.items() if key != Sections.EXECUTORS}
            settings.append((section, _dumps(options)))
        agent_executors = data.get(Sections.AGENT, {}).get(Sections.EXECUTORS) or {}
        for position, (name, executor) in enumerate(agent_executors.items()):
            executor_config = {
                key: value
                for key, value in executor.items()
                if key not in (Sections.EXECUTOR_PARAMS, Sections.EXECUTOR_VARENVS)
            }
            executors.append(
                (
                    name,
                    position,
                    _dumps(executor_config),
                    _dumps(executor.get(Sections.EXECUTOR_PARAMS, {})),
                    _dumps(executor.get(Sections.EXECUTOR_VARENVS, {})),
                )
            )
        # A single transaction, so a failed save leaves the previous config untouched
        with conn:
            conn.execute("DELETE FROM settings")
            conn.execute("DELETE FROM executors")
            conn.executemany("INSERT INTO settings (section, options) VALUES (?, ?)", settings)
            conn.executemany(
                "INSERT INTO executors (name, position, config, params, varenvs) VALUES (?, ?, ?, ?, ?)",
                executors,
            )


def load_config(store: ConfigStore):
    """Load the store into config.instance, keeping the same dict object"""
    data = store.load()
    config.instance.clear()
    config.instance.update(data)


def persist_config(store: ConfigStore):
    store.save(config.instance)
