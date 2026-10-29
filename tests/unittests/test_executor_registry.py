import json
from copy import deepcopy

import pytest

from faraday_agent_dispatcher import config, executor_registry
from faraday_agent_dispatcher.config import Sections
from faraday_agent_dispatcher.config_store import SqliteStore, YamlStore, load_config
from faraday_agent_dispatcher.dispatcher import Dispatcher, DispatcherNamespace
from faraday_agent_dispatcher.executor import Executor
from faraday_agent_dispatcher.executor_registry import ExecutorConfigError, ExecutorRegistry
from faraday_agent_dispatcher.utils.metadata_utils import executor_metadata

BASE_CONFIG = {
    Sections.SERVER: {
        "host": "localhost",
        "api_port": 5985,
        "websocket_port": 5985,
        "ssl": False,
        "ssl_ignore": False,
        "ssl_cert": "",
    },
    Sections.TOKENS: {"agent": "a" * 64},
    Sections.AGENT: {
        "agent_name": "scanner-01",
        "remote_config": True,
        Sections.EXECUTORS: {
            "custom": {
                "cmd": "exit 0",
                "max_size": 65536,
                Sections.EXECUTOR_PARAMS: {},
                Sections.EXECUTOR_VARENVS: {"FOO": "bar"},
            },
        },
    },
}


@pytest.fixture(params=["yaml", "sqlite"])
def store(request, tmp_path):
    store = YamlStore(tmp_path / "dispatcher.yaml") if request.param == "yaml" else SqliteStore(tmp_path / "d.db")
    store.save(deepcopy(BASE_CONFIG))
    load_config(store)
    return store


@pytest.fixture(autouse=True)
def tools_installed(monkeypatch):
    async def check_commands(metadata, verbose=True):
        return True

    monkeypatch.setattr(executor_registry, "check_commands", check_commands)


@pytest.fixture
def registry(store) -> ExecutorRegistry:
    return ExecutorRegistry(store)


def stored_executors(store):
    return store.load()[Sections.AGENT][Sections.EXECUTORS]


@pytest.mark.asyncio
async def test_create_from_manifest(registry, store):
    message = await registry.apply(
        {"action": "create", "name": "nessus_prod", "repo_name": "nessus", "varenvs": {"NESSUS_URL": "https://n:8834"}}
    )
    assert "created" in message

    created = stored_executors(store)["nessus_prod"]
    metadata = executor_metadata("nessus")
    assert created["repo_executor"] == metadata["repo_executor"]
    assert created[Sections.EXECUTOR_PARAMS] == metadata["arguments"]
    assert created[Sections.EXECUTOR_VARENVS] == {"NESSUS_URL": "https://n:8834"}
    assert created["enabled"] is True
    assert registry.build_executors()["nessus_prod"].enabled


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "request_data, error",
    [
        ({"action": "create", "name": "custom", "repo_name": "nessus"}, "already exists"),
        ({"action": "create", "name": "x", "repo_name": "not_a_tool"}, "Unknown executor"),
        ({"action": "create", "name": "x", "cmd": "rm -rf /"}, "only be configured locally"),
        ({"action": "create", "name": "x", "repo_name": "nessus", "varenvs": {"LD_PRELOAD": "/x.so"}}, "LD_PRELOAD"),
        (
            {"action": "create", "name": "x", "repo_name": "nessus", "varenvs": {"NESSUS_URL": {}}},
            "string or a number",
        ),
        ({"action": "create", "name": "with space", "repo_name": "nessus"}, "Invalid executor"),
        ({"action": "create", "name": "x", "repo_name": "nessus", "enabled": "yes"}, "boolean"),
        ({"action": "update", "name": "missing", "enabled": False}, "does not exist"),
        ({"action": "update", "name": "custom", "varenvs": {"PATH": "/tmp"}}, "only enabled can be changed"),
        ({"action": "delete", "name": "missing"}, "does not exist"),
        ({"action": "rename", "name": "custom"}, "Unknown action"),
        ({"action": "delete"}, "name is mandatory"),
        ("not a dict", "Invalid executor_config request"),
    ],
)
async def test_rejected_requests_change_nothing(registry, store, request_data, error):
    before = store.load()
    with pytest.raises(ExecutorConfigError, match=error):
        await registry.apply(request_data)
    assert store.load() == before
    assert config.instance == before


@pytest.mark.asyncio
async def test_create_requires_installed_tool(registry, monkeypatch):
    async def missing(metadata, verbose=True):
        return False

    monkeypatch.setattr(executor_registry, "check_commands", missing)
    with pytest.raises(ExecutorConfigError, match="Missing dependencies for nessus"):
        await registry.apply({"action": "create", "name": "n", "repo_name": "nessus"})


@pytest.mark.asyncio
async def test_update_merges_varenvs(registry, store):
    await registry.apply(
        {
            "action": "create",
            "name": "n",
            "repo_name": "nessus",
            "varenvs": {"NESSUS_URL": "https://n", "NESSUS_USERNAME": "admin"},
        }
    )
    # Faraday never knows the current values: missing keys are kept and None removes
    await registry.apply(
        {"action": "update", "name": "n", "varenvs": {"NESSUS_PASSWORD": 1234, "NESSUS_USERNAME": None}}
    )
    assert stored_executors(store)["n"][Sections.EXECUTOR_VARENVS] == {
        "NESSUS_URL": "https://n",
        "NESSUS_PASSWORD": 1234,
    }


@pytest.mark.asyncio
async def test_enable_disable_custom_executor(registry, store):
    await registry.apply({"action": "update", "name": "custom", "enabled": False})
    assert stored_executors(store)["custom"]["enabled"] is False
    assert not registry.build_executors()["custom"].enabled

    await registry.apply({"action": "update", "name": "custom", "enabled": True})
    assert stored_executors(store)["custom"]["enabled"] is True


@pytest.mark.asyncio
async def test_delete(registry, store):
    await registry.apply({"action": "delete", "name": "custom"})
    assert stored_executors(store) == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("value", [False, "false", "False", "f", None], ids=repr)
async def test_remote_config_disabled(registry, store, value):
    if value is None:
        # Disabled unless the agent opts in
        config.instance[Sections.AGENT].pop("remote_config")
    else:
        config.instance[Sections.AGENT]["remote_config"] = value
    assert not registry.remote_config_enabled
    with pytest.raises(ExecutorConfigError, match="disabled"):
        await registry.apply({"action": "delete", "name": "custom"})
    assert "custom" in stored_executors(store)


@pytest.mark.parametrize("value", [True, "true", "True"], ids=repr)
def test_remote_config_enabled(registry, value):
    config.instance[Sections.AGENT]["remote_config"] = value
    assert registry.remote_config_enabled


def test_remote_config_must_be_a_bool(store):
    config.instance[Sections.AGENT]["remote_config"] = "nope"
    with pytest.raises(ValueError, match="remote_config"):
        config.control_config()


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["a/b", "x,y", "c\\d"])
async def test_create_rejects_wizard_invalid_names(registry, store, name):
    with pytest.raises(ExecutorConfigError, match="can't contain"):
        await registry.apply({"action": "create", "name": name, "repo_name": "nessus"})
    assert name not in stored_executors(store)


@pytest.mark.parametrize("value, enabled", [("false", False), ("False", False), ("true", True), (False, False)])
def test_executor_enabled_parses_strings(value, enabled):
    executor = Executor("x", {"cmd": "exit 0", "max_size": 65536, "enabled": value})
    assert executor.enabled is enabled


def test_executor_enabled_must_be_a_bool():
    with pytest.raises(ValueError, match="enabled"):
        Executor("x", {"cmd": "exit 0", "max_size": 65536, "enabled": "nope"})


@pytest.mark.asyncio
async def test_failed_save_rolls_back(registry, monkeypatch):
    def broken_save(data):
        raise PermissionError("read-only file system")

    monkeypatch.setattr(registry.store, "save", broken_save)
    with pytest.raises(ExecutorConfigError, match="read-only file system"):
        await registry.apply({"action": "delete", "name": "custom"})
    assert "custom" in config.instance[Sections.AGENT][Sections.EXECUTORS]


class FakeSio:
    def __init__(self):
        self.emitted = []

    async def emit(self, event, data, namespace=None):
        self.emitted.append((event, data, namespace))


@pytest.fixture
def dispatcher(store, monkeypatch) -> Dispatcher:
    dispatcher = Dispatcher(None, store=store)
    dispatcher.sio = FakeSio()

    async def reset_websocket_token():
        return "new-websocket-token"

    monkeypatch.setattr(dispatcher, "reset_websocket_token", reset_websocket_token)
    return dispatcher


def test_join_agent_payload(dispatcher):
    config.instance[Sections.AGENT][Sections.EXECUTORS]["custom"]["enabled"] = False
    dispatcher.executors = dispatcher.registry.build_executors()

    payload = dispatcher.join_agent_payload()
    assert payload["features"] == ["remote_config"]
    (executor,) = payload["executors"]
    # Disabled executors are announced, and no varenv value leaves the agent
    assert executor["executor_name"] == "custom"
    assert executor["enabled"] is False
    assert executor["varenvs_set"] == ["FOO"]
    assert "bar" not in json.dumps(payload)


def test_join_agent_payload_without_remote_config(dispatcher):
    config.instance[Sections.AGENT]["remote_config"] = False
    assert "features" not in dispatcher.join_agent_payload()


@pytest.mark.asyncio
async def test_apply_executor_config_announces(dispatcher):
    status = await dispatcher.apply_executor_config(
        {"request_id": "r1", "action": "create", "name": "n", "repo_name": "nessus"}
    )
    assert status == {"request_id": "r1", "successful": True, "message": "Executor n (nessus) created"}
    assert "n" in dispatcher.executors

    ((event, payload, namespace),) = dispatcher.sio.emitted
    assert (event, namespace) == ("join_agent", "/dispatcher")
    # Faraday rejects a websocket token older than 60 seconds
    assert payload["token"] == "new-websocket-token"
    assert {e["executor_name"] for e in payload["executors"]} == {"custom", "n"}


@pytest.mark.asyncio
async def test_apply_executor_config_rejected(dispatcher):
    status = await dispatcher.apply_executor_config({"request_id": "r2", "action": "delete", "name": "missing"})
    assert status["successful"] is False
    assert status["request_id"] == "r2"
    assert "does not exist" in status["message"]
    assert dispatcher.sio.emitted == []


@pytest.mark.asyncio
async def test_capabilities_payload(dispatcher, monkeypatch):
    async def only_nessus(metadata, verbose=True):
        return metadata.get("name") == "nessus"

    monkeypatch.setattr("faraday_agent_dispatcher.dispatcher.check_commands", only_nessus)
    payload = await dispatcher.capabilities_payload()
    available = {e["repo_name"]: e["available"] for e in payload["executors"]}
    assert available["nessus"] is True
    assert not any(value for name, value in available.items() if name != "nessus")
    assert payload["manifests_count"] == len(dispatcher.bundled_manifests())


@pytest.mark.asyncio
async def test_capabilities_scan_is_cached(dispatcher, monkeypatch):
    calls = []

    async def counting_check(metadata, verbose=True):
        calls.append(metadata.get("name"))
        return True

    monkeypatch.setattr("faraday_agent_dispatcher.dispatcher.check_commands", counting_check)
    await dispatcher.capabilities_payload()
    scanned = len(calls)
    assert scanned > 0
    await dispatcher.capabilities_payload()
    assert len(calls) == scanned

    monkeypatch.setattr("faraday_agent_dispatcher.dispatcher.CAPABILITIES_CACHE_SECONDS", -1)
    await dispatcher.capabilities_payload()
    assert len(calls) == 2 * scanned


@pytest.mark.asyncio
async def test_reconnect_cancels_previous_capabilities_task(dispatcher, monkeypatch):
    import asyncio

    started = []

    async def slow_send(self):
        started.append(asyncio.current_task())
        await asyncio.sleep(60)

    async def emit(self, event, data=None, **kwargs):
        pass

    async def refresh():
        pass

    monkeypatch.setattr(DispatcherNamespace, "send_capabilities", slow_send)
    monkeypatch.setattr(DispatcherNamespace, "emit", emit)
    monkeypatch.setattr(dispatcher, "refresh_websocket_token", refresh)
    namespace = DispatcherNamespace(dispatcher=dispatcher, namespace="/dispatcher")

    await namespace.on_connect()
    first = dispatcher.capabilities_task
    await namespace.on_connect()
    second = dispatcher.capabilities_task
    await asyncio.sleep(0)
    assert first is not second
    assert first.cancelled()
    second.cancel()


def test_manifests_payloads(dispatcher, monkeypatch):
    monkeypatch.setattr("faraday_agent_dispatcher.dispatcher.MANIFESTS_CHUNK_BYTES", 64 * 1024)
    bundled = dispatcher.bundled_manifests()
    payloads = dispatcher.manifests_payloads()

    assert len(payloads) > 1
    assert [p["part"] for p in payloads] == list(range(1, len(payloads) + 1))
    assert {p["parts"] for p in payloads} == {len(payloads)}
    assert len({p["manifests_digest"] for p in payloads}) == 1
    # Every bundled manifest is sent exactly once, and no message gets near Socket.IO's 1MB limit
    merged = {}
    for payload in payloads:
        assert not set(merged) & set(payload["manifests"])
        merged.update(payload["manifests"])
        assert len(json.dumps(payload)) < 1000000
    assert merged == bundled
    # Released manifests are served by Faraday itself
    assert "nessus" not in merged


def test_bundled_manifests_ignore_installed_parameters_types(dispatcher, monkeypatch):
    """The Docker image copies the bundled manifests into the installed parameters types"""
    from faraday_agent_dispatcher.utils.metadata_utils import all_manifests, local_manifests

    monkeypatch.setattr("faraday_agent_dispatcher.dispatcher.get_manifests", lambda version=None: all_manifests())
    assert dispatcher.bundled_manifests() == local_manifests()
    assert len(dispatcher.bundled_manifests()) > 0


class RecordingNamespace(DispatcherNamespace):
    def __init__(self, dispatcher):
        super().__init__(dispatcher=dispatcher, namespace="/dispatcher")
        self.emitted = []

    async def emit(self, event, data=None, *args, **kwargs):
        self.emitted.append((event, data))


@pytest.mark.asyncio
async def test_namespace_executor_config(dispatcher):
    namespace = RecordingNamespace(dispatcher)
    await namespace.on_executor_config({"request_id": "r3", "action": "update", "name": "custom", "enabled": False})
    assert namespace.emitted == [
        ("executor_config_status", {"request_id": "r3", "successful": True, "message": "Executor custom updated"})
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("executor, message", [("custom", "is disabled"), ("missing", "not exists")])
async def test_run_rejected_with_run_status(dispatcher, executor, message):
    config.instance[Sections.AGENT][Sections.EXECUTORS]["custom"]["enabled"] = False
    dispatcher.executors = dispatcher.registry.build_executors()
    namespace = RecordingNamespace(dispatcher)

    await namespace.on_run({"workspaces": ["ws"], "execution_ids": [7], "executor": executor, "args": {}})

    ((event, data),) = namespace.emitted
    # Faraday only handles the run_status event, with a JSON string
    assert event == "run_status"
    status = json.loads(data)
    assert status["execution_ids"] == [7]
    assert status["successful"] is False
    assert message in status["message"]


@pytest.mark.asyncio
async def test_remote_config_over_socketio(store, monkeypatch):
    """A real Socket.IO server playing Faraday's role"""
    import asyncio

    import socketio
    from aiohttp import web

    server = socketio.AsyncServer(async_mode="aiohttp")
    app = web.Application()
    server.attach(app)
    events = ("join_agent", "executor_config_status", "agent_capabilities", "agent_manifests")
    received = {name: asyncio.Queue() for name in events}

    for event, queue in received.items():

        async def handler(sid, data, queue=queue):
            await queue.put((sid, data))

        server.on(event, handler, namespace="/dispatcher")

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]

    async def fast_check(metadata, verbose=True):
        return metadata.get("name") == "nessus"

    monkeypatch.setattr("faraday_agent_dispatcher.dispatcher.check_commands", fast_check)
    dispatcher = Dispatcher(None, store=store)

    async def reset_websocket_token():
        return "websocket-token"

    monkeypatch.setattr(dispatcher, "reset_websocket_token", reset_websocket_token)
    namespace = DispatcherNamespace(dispatcher=dispatcher, namespace="/dispatcher")
    dispatcher.sio.register_namespace(namespace)

    async def next_event(name):
        return await asyncio.wait_for(received[name].get(), timeout=10)

    try:
        await dispatcher.sio.connect(f"http://127.0.0.1:{port}")
        sid, join = await next_event("join_agent")
        assert join["features"] == ["remote_config"]
        assert [e["executor_name"] for e in join["executors"]] == ["custom"]

        _, capabilities = await next_event("agent_capabilities")
        available = [e["repo_name"] for e in capabilities["executors"] if e["available"]]
        assert available == ["nessus"]
        _, manifests = await next_event("agent_manifests")
        assert manifests["manifests_digest"] == capabilities["manifests_digest"]

        await server.emit(
            "executor_config",
            {"request_id": "r1", "action": "create", "name": "n", "repo_name": "nessus"},
            to=sid,
            namespace="/dispatcher",
        )
        _, status = await next_event("executor_config_status")
        assert status == {"request_id": "r1", "successful": True, "message": "Executor n (nessus) created"}

        _, join = await next_event("join_agent")
        assert {e["executor_name"] for e in join["executors"]} == {"custom", "n"}
        assert "n" in stored_executors(store)
    finally:
        await dispatcher.sio.disconnect()
        await runner.cleanup()
