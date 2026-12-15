import socket
from pathlib import Path

import click
import pytest
from click.testing import CliRunner
from itsdangerous import TimestampSigner

from faraday_agent_dispatcher import config
from faraday_agent_dispatcher.cli import main as cli_main
from faraday_agent_dispatcher.cli.utils.run_options import (
    RunOptions,
    apply_run_options,
    apply_server_url,
    validate_dispatcher_id,
    validate_url,
)
from faraday_agent_dispatcher.config import Sections
from faraday_agent_dispatcher.config_store import SqliteStore, YamlStore
from faraday_agent_dispatcher.dispatcher import Dispatcher
from tests.utils.testing_faraday_server import FaradayTestConfig, test_config  # noqa: F401

AGENT_TOKEN = "a" * 64
DISPATCHER_ID = "Ab3_-" + "x" * 17


@pytest.mark.parametrize(
    "url, expected",
    [
        ("http://faraday.local", {"host": "faraday.local", "ssl": False, "api_port": 5985, "websocket_port": 5985}),
        ("https://faraday.local", {"host": "faraday.local", "ssl": True, "api_port": 443, "websocket_port": 443}),
        (
            "https://faraday.local:8443",
            {"host": "faraday.local", "ssl": True, "api_port": 8443, "websocket_port": 8443},
        ),
        (
            "https://faraday.local/faraday/",
            {"host": "faraday.local", "ssl": True, "api_port": 443, "websocket_port": 443, "base_route": "faraday"},
        ),
    ],
)
def test_apply_server_url(url, expected):
    server = {"host": "old", "base_route": "old_route", "ssl_cert": "/ca.crt"}
    apply_server_url(server, url)
    # Settings not derived from the URL are kept
    assert server == {**expected, "ssl_cert": "/ca.crt"}


@pytest.mark.parametrize("url", ["faraday.local", "ftp://faraday.local", "https://"])
def test_validate_url_rejects(url):
    with pytest.raises(click.BadParameter):
        validate_url(None, None, url)


def test_validate_url_accepts_none():
    assert validate_url(None, None, None) is None


@pytest.fixture(params=["yaml", "sqlite"])
def new_store(request, tmp_path):
    if request.param == "yaml":
        return YamlStore(tmp_path / "dispatcher.yaml")
    return SqliteStore(tmp_path / "dispatcher.db", import_from=tmp_path / "dispatcher.yaml")


def test_bootstrap_new_config(new_store):
    options = RunOptions(url="https://faraday.local", agent_token=AGENT_TOKEN, ssl_ignore=True)
    apply_run_options(new_store, options, config_existed=False)

    stored = new_store.load()
    assert stored[Sections.SERVER]["host"] == "faraday.local"
    assert stored[Sections.SERVER]["ssl"] is True
    assert stored[Sections.SERVER]["ssl_ignore"] is True
    assert stored[Sections.TOKENS]["agent"] == AGENT_TOKEN
    assert stored[Sections.AGENT]["agent_name"] == socket.gethostname()


def test_remote_config_option_is_saved(new_store):
    apply_run_options(new_store, RunOptions(url="https://faraday.local", remote_config=True), config_existed=False)
    assert new_store.load()[Sections.AGENT]["remote_config"] is True


def test_existing_config_keeps_name(new_store):
    apply_run_options(new_store, RunOptions(url="https://faraday.local", name="scanner-01"), config_existed=False)
    apply_run_options(new_store, RunOptions(url="https://other.local"), config_existed=True)

    stored = new_store.load()
    assert stored[Sections.SERVER]["host"] == "other.local"
    assert stored[Sections.AGENT]["agent_name"] == "scanner-01"


def test_invalid_option_is_not_persisted(tmp_path):
    store = YamlStore(tmp_path / "dispatcher.yaml")
    apply_run_options(store, RunOptions(url="https://faraday.local"), config_existed=False)
    before = store.load()

    with pytest.raises(ValueError):
        apply_run_options(store, RunOptions(agent_token="short"), config_existed=True)
    assert store.load() == before


def test_bootstrap_does_not_exit_without_config(tmp_path):
    missing = tmp_path / "missing.yaml"
    logger = cli_main.logging.get_logger()
    store = cli_main.process_config_file(None, False, tmp_path / "dispatcher.db", logger, bootstrap=True)
    assert isinstance(store, SqliteStore)
    with pytest.raises(SystemExit):
        cli_main.process_config_file(missing, True, tmp_path / "other.db", logger)


def test_config_exists(tmp_path):
    yaml_path = tmp_path / "dispatcher.yaml"
    assert not cli_main.config_exists(YamlStore(yaml_path))
    assert not cli_main.config_exists(SqliteStore(tmp_path / "dispatcher.db", import_from=yaml_path))
    yaml_path.write_text(Path(config.EXAMPLE_CONFIG_FILENAME).read_text())
    assert cli_main.config_exists(YamlStore(yaml_path))
    assert cli_main.config_exists(SqliteStore(tmp_path / "dispatcher.db", import_from=yaml_path))


def test_run_reads_environment(monkeypatch, tmp_path):
    received = {}

    async def fake_main(config_file, logger, token, use_db, db_file, run_options, dispatcher_id):
        received["run_options"] = run_options
        received["dispatcher_id"] = dispatcher_id
        return 0

    monkeypatch.setattr(cli_main, "main", fake_main)
    env = {
        "FARADAY_URL": "https://faraday.local",
        "FARADAY_AGENT_TOKEN": AGENT_TOKEN,
        "FARADAY_AGENT_NAME": "scanner-01",
        "FARADAY_SSL_CERT": "/ca.crt",
        "FARADAY_SSL_IGNORE": "true",
        "FARADAY_REMOTE_CONFIG": "true",
        "FARADAY_DISPATCHER_ID": DISPATCHER_ID,
    }
    result = CliRunner().invoke(cli_main.run, ["--logdir", str(tmp_path)], env=env)

    assert result.exit_code == 0, result.output
    assert received["run_options"] == RunOptions(
        url="https://faraday.local",
        agent_token=AGENT_TOKEN,
        name="scanner-01",
        ssl_cert="/ca.crt",
        ssl_ignore=True,
        remote_config=True,
    )
    # Only used to register, so it isn't a run option saved in the config
    assert received["dispatcher_id"] == DISPATCHER_ID


def test_run_without_options_changes_nothing(monkeypatch, tmp_path):
    received = {}

    async def fake_main(config_file, logger, token, use_db, db_file, run_options, dispatcher_id):
        received["run_options"] = run_options
        received["dispatcher_id"] = dispatcher_id
        return 0

    monkeypatch.setattr(cli_main, "main", fake_main)
    for var in (
        "FARADAY_URL",
        "FARADAY_AGENT_TOKEN",
        "FARADAY_AGENT_NAME",
        "FARADAY_SSL_CERT",
        "FARADAY_SSL_IGNORE",
        "FARADAY_REMOTE_CONFIG",
        "FARADAY_DISPATCHER_ID",
    ):
        monkeypatch.delenv(var, raising=False)
    result = CliRunner().invoke(cli_main.run, ["--logdir", str(tmp_path)])

    assert result.exit_code == 0, result.output
    assert not received["run_options"].any()
    assert received["dispatcher_id"] is None


def test_run_rejects_bad_url(tmp_path):
    result = CliRunner().invoke(cli_main.run, ["--logdir", str(tmp_path), "--url", "faraday.local"])
    assert result.exit_code == 2
    assert "must be an http(s) URL" in result.output


@pytest.mark.asyncio
async def test_start_from_url_and_agent_token(test_config: FaradayTestConfig, tmp_path):  # noqa F811
    client = test_config.client
    scheme = "https" if test_config.is_ssl else "http"
    host = "localhost" if test_config.is_ssl else client.host
    base_route = f"/{test_config.base_route}" if test_config.base_route else ""
    options = RunOptions(
        url=f"{scheme}://{host}:{client.port}{base_route}",
        agent_token=test_config.agent_token,
        ssl_cert=str(test_config.ssl_cert_path / "ok.crt") if test_config.is_ssl else None,
    )
    store = YamlStore(tmp_path / "dispatcher.yaml")
    apply_run_options(store, options, config_existed=False)

    dispatcher = Dispatcher(client.session, store=store)
    # No registration token: the agent token is used straight away
    await dispatcher.register()

    assert dispatcher.agent_token == test_config.agent_token
    signer = TimestampSigner(test_config.app_config["SECRET_KEY"], salt="websocket_agent")
    assert int(signer.unsign(dispatcher.websocket_token).decode("utf-8")) == test_config.agent_id


@pytest.mark.parametrize(
    "dispatcher_id", ["short", DISPATCHER_ID + "x", DISPATCHER_ID[:-1] + "/", DISPATCHER_ID[:-1] + " ", ""]
)
def test_validate_dispatcher_id_rejects(dispatcher_id):
    with pytest.raises(click.BadParameter, match="22 characters"):
        validate_dispatcher_id(None, None, dispatcher_id)


def test_validate_dispatcher_id_accepts():
    assert validate_dispatcher_id(None, None, DISPATCHER_ID) == DISPATCHER_ID
    assert validate_dispatcher_id(None, None, None) is None


def test_run_rejects_bad_dispatcher_id(tmp_path):
    result = CliRunner().invoke(cli_main.run, ["--logdir", str(tmp_path), "--dispatcher-id", "nope"])
    assert result.exit_code == 2
    assert "22 characters" in result.output


def registration_store(test_config, tmp_path, **options):  # noqa F811
    client = test_config.client
    scheme = "https" if test_config.is_ssl else "http"
    host = "localhost" if test_config.is_ssl else client.host
    base_route = f"/{test_config.base_route}" if test_config.base_route else ""
    options = RunOptions(
        url=f"{scheme}://{host}:{client.port}{base_route}",
        ssl_cert=str(test_config.ssl_cert_path / "ok.crt") if test_config.is_ssl else None,
        name="scanner-01",
        **options,
    )
    store = YamlStore(tmp_path / "dispatcher.yaml")
    apply_run_options(store, options, config_existed=False)
    return store


@pytest.mark.asyncio
async def test_register_claims_pending_agent(test_config: FaradayTestConfig, tmp_path):  # noqa F811
    store = registration_store(test_config, tmp_path)
    dispatcher = Dispatcher(test_config.client.session, store=store)
    await dispatcher.register(test_config.registration_token, test_config.dispatcher_id)

    (registration,) = test_config.registrations
    assert registration["dispatcher_id"] == test_config.dispatcher_id
    assert dispatcher.agent_token == test_config.agent_token
    # The agent keeps the name and description given in Faraday's wizard
    saved = store.load()
    assert saved[Sections.AGENT]["agent_name"] == dispatcher.agent_name == "ui-agent"
    assert saved[Sections.AGENT]["description"] == "Created in the wizard"
    assert saved[Sections.TOKENS]["agent"] == test_config.agent_token
    # Single use, never saved
    assert test_config.dispatcher_id not in (tmp_path / "dispatcher.yaml").read_text()


@pytest.mark.asyncio
async def test_register_without_dispatcher_id(test_config: FaradayTestConfig, tmp_path):  # noqa F811
    store = registration_store(test_config, tmp_path)
    dispatcher = Dispatcher(test_config.client.session, store=store)
    await dispatcher.register(test_config.registration_token)

    (registration,) = test_config.registrations
    assert "dispatcher_id" not in registration
    assert store.load()[Sections.AGENT]["agent_name"] == "scanner-01"


@pytest.mark.asyncio
async def test_register_unknown_dispatcher_id(test_config: FaradayTestConfig, tmp_path, capsys):  # noqa F811
    store = registration_store(test_config, tmp_path)
    dispatcher = Dispatcher(test_config.client.session, store=store)
    with pytest.raises(SystemExit):
        await dispatcher.register(test_config.registration_token, "u" * 22)

    assert len(test_config.registrations) == 1
    output = capsys.readouterr().out
    assert "Unknown or already used dispatcher id" in output
    assert "generate a new command" in output
    assert Sections.TOKENS not in store.load()


@pytest.mark.asyncio
async def test_register_with_null_description(test_config: FaradayTestConfig, tmp_path):  # noqa F811
    store = registration_store(test_config, tmp_path)
    saved = store.load()
    saved[Sections.AGENT]["description"] = None
    store.save(saved)
    dispatcher = Dispatcher(test_config.client.session, store=store)
    await dispatcher.register(test_config.registration_token)

    assert test_config.registrations[-1]["description"] == ""
    assert store.load()[Sections.TOKENS]["agent"] == test_config.agent_token


@pytest.mark.asyncio
async def test_register_validation_error(test_config: FaradayTestConfig, tmp_path, capsys):  # noqa F811
    store = registration_store(test_config, tmp_path)
    dispatcher = Dispatcher(test_config.client.session, store=store)
    # Any field Faraday's schema rejects
    dispatcher.description = None
    with pytest.raises(SystemExit):
        await dispatcher.register(test_config.registration_token)

    output = capsys.readouterr().out
    assert "Faraday rejected the registration" in output
    assert "Field may not be null." in output
    assert "generate a new command" not in output
    assert Sections.TOKENS not in store.load()


@pytest.mark.asyncio
async def test_register_rejects_bad_dispatcher_id_locally(
    test_config: FaradayTestConfig, tmp_path, monkeypatch, capsys  # noqa F811
):
    store = registration_store(test_config, tmp_path)
    dispatcher = Dispatcher(test_config.client.session, store=store)

    async def no_connection():
        raise AssertionError("the dispatcher id is checked before any request")

    monkeypatch.setattr(dispatcher, "check_connection", no_connection)
    with pytest.raises(SystemExit):
        await dispatcher.register(test_config.registration_token, "bad id")
    assert "dispatcher id must be the 22 characters id" in capsys.readouterr().out
    assert test_config.registrations == []


@pytest.mark.asyncio
async def test_registered_agent_ignores_dispatcher_id(test_config: FaradayTestConfig, tmp_path):  # noqa F811
    store = registration_store(test_config, tmp_path, agent_token=test_config.agent_token)
    dispatcher = Dispatcher(test_config.client.session, store=store)
    await dispatcher.register(None, test_config.dispatcher_id)

    assert test_config.registrations == []
    assert dispatcher.agent_token == test_config.agent_token
