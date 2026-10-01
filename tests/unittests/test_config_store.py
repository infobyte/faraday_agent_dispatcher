import sqlite3
import stat
from pathlib import Path

import pytest
import yaml

from faraday_agent_dispatcher import config
from faraday_agent_dispatcher.cli.main import build_store, process_config_file
from faraday_agent_dispatcher.config import Sections
from faraday_agent_dispatcher.config_store import SqliteStore, YamlStore, load_config, persist_config
from faraday_agent_dispatcher.logger import get_logger
from tests.utils.testing_faraday_server import test_logger_handler  # noqa: F401

CONFIG = {
    Sections.SERVER: {
        "host": "faraday.example.com",
        "api_port": 5985,
        "websocket_port": 5985,
        "ssl": True,
        "ssl_ignore": False,
        "ssl_cert": "",
        "base_route": None,
    },
    Sections.TOKENS: {"agent": "a" * 64},
    Sections.AGENT: {
        "agent_name": "scanner-01",
        "description": "",
        Sections.EXECUTORS: {
            "zz_first": {
                "repo_executor": "nmap.py",
                "repo_name": "nmap",
                "max_size": "65536",
                "website": "https://nmap.org",
                Sections.EXECUTOR_PARAMS: {
                    "target": {"mandatory": True, "type": "string", "base": "string"},
                    "ports": {"mandatory": False, "type": ["list", "string"], "base": "list"},
                },
                Sections.EXECUTOR_VARENVS: {"PORT": 8080, "KEY": "secret"},
            },
            "aa_second": {
                "cmd": "exit 0",
                "max_size": 65536,
                Sections.EXECUTOR_PARAMS: {},
                Sections.EXECUTOR_VARENVS: {},
            },
        },
    },
}


@pytest.fixture
def yaml_path(tmp_path) -> Path:
    path = tmp_path / "dispatcher.yaml"
    with path.open("w") as f:
        yaml.dump(CONFIG, f)
    return path


@pytest.fixture
def db_path(tmp_path) -> Path:
    return tmp_path / "dispatcher.db"


def test_yaml_store_round_trip(tmp_path):
    store = YamlStore(tmp_path / "dispatcher.yaml")
    store.save(CONFIG)
    assert store.load() == CONFIG


def test_sqlite_store_round_trip(db_path):
    store = SqliteStore(db_path)
    store.save(CONFIG)
    loaded = store.load()
    assert loaded == CONFIG
    # Executors keep their order, the agent depends on it to announce them
    assert list(loaded[Sections.AGENT][Sections.EXECUTORS]) == ["zz_first", "aa_second"]


def test_sqlite_store_imports_yaml_once(db_path, yaml_path):
    original_yaml = yaml_path.read_bytes()
    store = SqliteStore(db_path, import_from=yaml_path)
    assert store.is_empty()

    assert store.load() == CONFIG
    assert not store.is_empty()
    assert yaml_path.read_bytes() == original_yaml

    # Once imported, the database is the source of truth
    with yaml_path.open("w") as f:
        yaml.dump({**CONFIG, Sections.TOKENS: {}}, f)
    assert store.load() == CONFIG


def test_sqlite_store_without_yaml_uses_example(db_path, tmp_path):
    missing_yaml = tmp_path / "missing.yaml"
    store = SqliteStore(db_path, import_from=missing_yaml)
    assert store.load() == config.read_example_config()
    # Unlike the yaml store, the example config is not copied to disk
    assert not missing_yaml.exists()


def test_sqlite_store_file_is_private(db_path):
    SqliteStore(db_path).save(CONFIG)
    assert stat.S_IMODE(db_path.stat().st_mode) == 0o600


def test_sqlite_store_rejects_newer_schema(db_path):
    SqliteStore(db_path).save(CONFIG)
    conn = sqlite3.connect(str(db_path))
    conn.execute(f"PRAGMA user_version = {SqliteStore.SCHEMA_VERSION + 1}")
    conn.close()
    with pytest.raises(ValueError, match="newer dispatcher"):
        SqliteStore(db_path).load()


def test_sqlite_store_failed_save_keeps_previous_config(db_path):
    store = SqliteStore(db_path)
    store.save(CONFIG)
    with pytest.raises(ValueError):
        store.save({**CONFIG, "broken": "not a section"})
    assert store.load() == CONFIG


def test_load_and_persist_keep_config_instance(db_path):
    instance = config.instance
    store = SqliteStore(db_path)
    store.save(CONFIG)
    load_config(store)
    # Modules import config.instance directly, it must remain the same object
    assert config.instance is instance
    assert config.instance == CONFIG

    config.instance[Sections.TOKENS]["agent"] = "b" * 64
    persist_config(store)
    assert store.load()[Sections.TOKENS]["agent"] == "b" * 64


def test_build_store_defaults_to_yaml(yaml_path):
    logger = get_logger()
    store = build_store(yaml_path, use_db=False, db_file=None, logger=logger)
    assert isinstance(store, YamlStore)
    assert store.path == yaml_path

    store = build_store(None, use_db=False, db_file=None, logger=logger)
    assert isinstance(store, YamlStore)
    assert store.path == Path(config.CONFIG_FILENAME)


@pytest.mark.parametrize("use_db, db_file", [(True, True), (False, True)], ids=["use-db", "db-file only"])
def test_build_store_sqlite(yaml_path, db_path, use_db, db_file):
    store = build_store(yaml_path, use_db=use_db, db_file=db_path if db_file else None, logger=get_logger())
    assert isinstance(store, SqliteStore)
    assert store.path == db_path
    assert store.import_from == yaml_path


def test_build_store_sqlite_default_path():
    store = build_store(None, use_db=True, db_file=None, logger=get_logger())
    assert isinstance(store, SqliteStore)
    assert store.path == config.DB_FILENAME
    assert store.import_from == Path(config.CONFIG_FILENAME)


def test_config_file_ignored_by_populated_db(yaml_path, db_path, test_logger_handler):  # noqa: F811
    SqliteStore(db_path).save(CONFIG)
    build_store(yaml_path, use_db=True, db_file=db_path, logger=get_logger())
    assert any(
        record.levelname == "WARNING" and "ignoring the config file" in record.message
        for record in test_logger_handler.history
    )


def test_run_with_empty_db_and_no_config_file_exits(db_path, tmp_path):
    with pytest.raises(SystemExit):
        process_config_file(tmp_path / "missing.yaml", use_db=True, db_file=db_path, logger=get_logger())
