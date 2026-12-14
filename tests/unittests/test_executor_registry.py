import asyncio
import json
import sys
from copy import deepcopy

import aiohttp
import pytest
import pytest_asyncio
import socketio
from aiohttp import web

from faraday_agent_dispatcher import config, executor_registry
from faraday_agent_dispatcher import dispatcher as dispatcher_module
from faraday_agent_dispatcher.config import Sections
from faraday_agent_dispatcher.config_store import SqliteStore, YamlStore, load_config
from faraday_agent_dispatcher.dispatcher import Dispatcher, DispatcherNamespace
from faraday_agent_dispatcher.executor import Executor
from faraday_agent_dispatcher.executor_registry import ExecutorConfigError, ExecutorRegistry
from faraday_agent_dispatcher.utils.control_values_utils import control_executors
from faraday_agent_dispatcher.utils.metadata_utils import executor_metadata, non_sensitive_environment_variables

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


@pytest.fixture
def nessus_metadata(monkeypatch):
    """The nessus manifest, marking which environment variables are not sensitive"""
    metadata = deepcopy(executor_metadata("nessus"))
    metadata["environment_variables_metadata"] = [
        {"name": "NESSUS_URL", "sensitive": False},
        {"name": "NESSUS_USERNAME", "sensitive": True},
        # Not declared in environment_variables, so it's never sent
        {"name": "LD_PRELOAD", "sensitive": False},
    ]
    monkeypatch.setattr(
        executor_registry, "executor_metadata", lambda name: deepcopy(metadata) if name == "nessus" else None
    )
    return metadata


async def create_nessus(registry):
    await registry.apply(
        {
            "action": "create",
            "name": "n",
            "repo_name": "nessus",
            "varenvs": {"NESSUS_URL": "https://n", "NESSUS_USERNAME": "admin", "NESSUS_PASSWORD": "secret"},
        }
    )
    config.instance[Sections.AGENT][Sections.EXECUTORS]["n"][Sections.EXECUTOR_VARENVS]["LD_PRELOAD"] = "x.so"


@pytest.mark.asyncio
async def test_read_only_non_sensitive_varenvs(registry, store, nessus_metadata):
    await create_nessus(registry)
    # NESSUS_PASSWORD has no entry, so it's sensitive
    assert registry.read({"action": "read", "name": " n "}) == ("Executor n read", {"NESSUS_URL": "https://n"})


@pytest.mark.asyncio
async def test_read_without_sensitivity_metadata(registry, store, monkeypatch):
    # Without the field, whatever the installed manifest says
    metadata = deepcopy(executor_metadata("nessus"))
    metadata.pop("environment_variables_metadata", None)
    monkeypatch.setattr(
        executor_registry, "executor_metadata", lambda name: deepcopy(metadata) if name == "nessus" else None
    )
    await create_nessus(registry)
    assert registry.read({"action": "read", "name": "n"}) == ("Executor n read", {})


def test_read_custom_executor(registry):
    assert registry.read({"action": "read", "name": "custom"}) == ("Executor custom read", {})


@pytest.mark.parametrize(
    "request_data, error",
    [
        ({"action": "read", "name": "missing"}, "does not exist"),
        ({"action": "read"}, "name is mandatory"),
        ({"action": "update", "name": "custom"}, "Unknown action update"),
        ("read", "Invalid executor_config request"),
    ],
)
def test_read_rejected(registry, request_data, error):
    with pytest.raises(ExecutorConfigError, match=error):
        registry.read(request_data)


def test_read_requires_remote_config(registry):
    config.instance[Sections.AGENT]["remote_config"] = False
    with pytest.raises(ExecutorConfigError, match="disabled"):
        registry.read({"action": "read", "name": "custom"})


@pytest.mark.parametrize(
    "entries, expected",
    [
        (None, set()),
        ("NESSUS_URL", set()),
        ([{"name": "NESSUS_URL"}], set()),
        ([{"name": "NESSUS_URL", "sensitive": "false"}], set()),
        ([{"name": "NESSUS_URL", "sensitive": 0}], set()),
        ([{"name": ["NESSUS_URL"], "sensitive": False}], set()),
        (["NESSUS_URL", {"name": "NESSUS_URL", "sensitive": False}], {"NESSUS_URL"}),
    ],
    ids=repr,
)
def test_non_sensitive_environment_variables(entries, expected):
    metadata = {"environment_variables": ["NESSUS_URL", "NESSUS_PASSWORD"]}
    if entries is not None:
        metadata["environment_variables_metadata"] = entries
    assert non_sensitive_environment_variables(metadata) == expected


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
    assert payload["features"] == ["remote_config", "remote_config_read"]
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
async def test_apply_executor_config_read(dispatcher, store, nessus_metadata):
    await create_nessus(dispatcher.registry)
    before = store.load()

    status = await dispatcher.apply_executor_config({"request_id": "r3", "action": "read", "name": "n"})
    assert status == {
        "request_id": "r3",
        "successful": True,
        "message": "Executor n read",
        "varenvs": {"NESSUS_URL": "https://n"},
    }
    # Nothing changes, so nothing is saved nor announced
    assert store.load() == before
    assert dispatcher.sio.emitted == []


@pytest.mark.asyncio
async def test_apply_executor_config_read_rejected(dispatcher):
    status = await dispatcher.apply_executor_config({"request_id": "r4", "action": "read", "name": "missing"})
    assert status == {"request_id": "r4", "successful": False, "message": "Executor missing does not exist"}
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
    # Tools known only by the dispatcher are listed too, Faraday filters by the manifests it has
    assert "adaptive_shield" in available
    assert set(payload) == {"version", "executors"}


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


def run_statuses(namespace):
    assert all(event == "run_status" for event, _ in namespace.emitted)
    return [json.loads(data) for _, data in namespace.emitted]


def assert_accepted(status):
    # Sent when the run takes its slot, so Faraday closes it if the connection is lost before it ends
    assert status["running"] is True
    assert status["successful"] is None
    assert "accepted" in status["message"]


class BulkCreateSession:
    """Plays Faraday's bulk_create, which receives each run's end"""

    def __init__(self):
        self.posted = []

    async def post(self, url, json=None, **kwargs):
        self.posted.append(json)
        return BulkCreateResponse()


class BulkCreateResponse:
    status = 201


def use_custom_cmd(dispatcher, cmd):
    config.instance[Sections.AGENT][Sections.EXECUTORS]["custom"]["cmd"] = cmd
    dispatcher.executors = dispatcher.registry.build_executors()
    dispatcher.session = BulkCreateSession()


@pytest.mark.asyncio
async def test_run_on_busy_agent_ends_with_final_status(dispatcher, monkeypatch):
    monkeypatch.setenv("DISPATCHER_MAX_CONCURRENT_RUNS", "1")
    semaphore, _ = dispatcher._run_state()
    await semaphore.acquire()
    namespace = RecordingNamespace(dispatcher)

    await namespace.on_run({"workspaces": ["ws"], "execution_ids": [7], "executor": "custom", "args": {}})

    # Faraday never hears "started running" for a run that didn't start
    (status,) = run_statuses(namespace)
    assert status["execution_ids"] == [7]
    assert status["running"] is False
    assert status["successful"] is False
    assert status["message"] == "agent busy"


@pytest.mark.asyncio
async def test_run_that_fails_to_start_ends_with_final_status(dispatcher, monkeypatch):
    async def broken_create_process(*args, **kwargs):
        raise OSError("fork failed")

    monkeypatch.setattr(dispatcher, "create_process", broken_create_process)
    namespace = RecordingNamespace(dispatcher)

    await namespace.on_run({"workspaces": ["ws"], "execution_ids": [7], "executor": "custom", "args": {}})

    accepted, status = run_statuses(namespace)
    assert_accepted(accepted)
    assert status["execution_ids"] == [7]
    assert status["running"] is False
    assert status["successful"] is False
    # The exception detail stays in the agent's log
    assert "fork failed" not in status["message"]


@pytest.mark.asyncio
@pytest.mark.parametrize("cmd, successful", [("exit 0", True), ("exit 3", False)])
async def test_run_ends_with_final_status(dispatcher, cmd, successful):
    use_custom_cmd(dispatcher, cmd)
    namespace = RecordingNamespace(dispatcher)

    await namespace.on_run({"workspaces": ["ws"], "execution_ids": [7], "executor": "custom", "args": {}})

    accepted, started, final = run_statuses(namespace)
    assert_accepted(accepted)
    assert started["running"] is True
    assert started["successful"] is None
    assert final["execution_ids"] == [7]
    assert final["running"] is False
    assert final["successful"] is successful


@pytest.mark.asyncio
async def test_concurrent_runs_report_their_own_execution_ids(dispatcher):
    use_custom_cmd(dispatcher, "sleep 0.2")
    namespace = RecordingNamespace(dispatcher)

    await asyncio.gather(
        *(
            namespace.on_run({"workspaces": ["ws"], "execution_ids": [ids], "executor": "custom", "args": {}})
            for ids in (1, 2, 3)
        )
    )

    finals = [status for status in run_statuses(namespace) if not status["running"]]
    assert sorted(status["execution_ids"][0] for status in finals) == [1, 2, 3]
    assert all(status["successful"] for status in finals)
    assert sorted(posted["execution_id"] for posted in dispatcher.session.posted) == [1, 2, 3]


class RecordingWebsocket:
    def __init__(self):
        self.sent = []
        self.open = True

    async def send(self, data):
        self.sent.append(json.loads(data))

    async def close(self, code=None, reason=None):
        self.open = False


def run_message(execution_ids):
    return json.dumps(
        {"action": "RUN", "execution_ids": execution_ids, "workspaces": ["ws"], "executor": "custom", "args": {}}
    )


@pytest.mark.asyncio
async def test_concurrent_websocket_runs_report_their_own_execution_ids(dispatcher):
    use_custom_cmd(dispatcher, "sleep 0.2")
    dispatcher.websocket = RecordingWebsocket()

    await asyncio.gather(*(dispatcher.run_once(run_message([ids])) for ids in (1, 2, 3)))

    for ids in (1, 2, 3):
        statuses = [status for status in dispatcher.websocket.sent if status["execution_ids"] == [ids]]
        assert [status.get("running") for status in statuses] == [True, None]
        assert statuses[-1]["successful"] is True
    assert sorted(posted["execution_id"] for posted in dispatcher.session.posted) == [1, 2, 3]


@pytest.mark.asyncio
async def test_websocket_run_on_busy_agent_reports_its_own_execution_ids(dispatcher, monkeypatch):
    monkeypatch.setenv("DISPATCHER_MAX_CONCURRENT_RUNS", "1")
    use_custom_cmd(dispatcher, "sleep 0.2")
    dispatcher.websocket = RecordingWebsocket()

    await asyncio.gather(dispatcher.run_once(run_message([1])), dispatcher.run_once(run_message([2])))

    (busy,) = [status for status in dispatcher.websocket.sent if status.get("message") == "agent busy"]
    assert busy["execution_ids"] == [2]
    assert [status["execution_ids"] for status in dispatcher.websocket.sent if status.get("successful")] == [[1]]


@pytest.mark.asyncio
async def test_websocket_run_failing_before_selecting_the_executor_reports_it(dispatcher):
    dispatcher.websocket = RecordingWebsocket()

    await dispatcher.run_once("not json")

    (status,) = dispatcher.websocket.sent
    assert status["successful"] is False
    assert status["execution_ids"] is None


class UnreachableFaradaySession:
    async def post(self, *args, **kwargs):
        # Meanwhile the executor fills the pipe and the reader's buffer, which pauses reading
        await asyncio.sleep(0.5)
        raise aiohttp.ClientConnectionError("Faraday unreachable")


# A result line, whose bulk_create fails, then more output than the pipe and the reader's buffer hold
FLOODING_EXECUTOR = (
    sys.executable + ' -c \'import sys; print("{}", flush=True); sys.stdout.write("x" * 300000 + "\\n")\''
)


async def slot_released(dispatcher):
    semaphore, processes = dispatcher._run_state()
    for _ in range(200):
        if not semaphore.locked() and not processes:
            return True
        await asyncio.sleep(0.05)
    return False


def count_dependency_checks(dispatcher, monkeypatch, result=True):
    running = {"now": 0, "peak": 0}

    async def check_cmds():
        running["now"] += 1
        running["peak"] = max(running["peak"], running["now"])
        await asyncio.sleep(0.2)
        running["now"] -= 1
        return result

    monkeypatch.setattr(dispatcher.executors["custom"], "check_cmds", check_cmds)
    return running


@pytest.mark.asyncio
async def test_run_failing_after_start_ends_the_executor_and_frees_its_slot(dispatcher, monkeypatch):
    monkeypatch.setenv("DISPATCHER_MAX_CONCURRENT_RUNS", "1")
    use_custom_cmd(dispatcher, FLOODING_EXECUTOR)
    dispatcher.session = UnreachableFaradaySession()
    namespace = RecordingNamespace(dispatcher)

    await namespace.on_run({"workspaces": ["ws"], "execution_ids": [7], "executor": "custom", "args": {}})

    accepted, started, final = run_statuses(namespace)
    assert_accepted(accepted)
    assert started["running"] is True
    assert final["running"] is False
    assert final["successful"] is False
    # Nobody reads its output anymore: left alive, it would block holding the slot
    assert await slot_released(dispatcher)


@pytest.mark.asyncio
async def test_websocket_run_failing_after_start_ends_the_executor_and_frees_its_slot(dispatcher, monkeypatch):
    monkeypatch.setenv("DISPATCHER_MAX_CONCURRENT_RUNS", "1")
    use_custom_cmd(dispatcher, FLOODING_EXECUTOR)
    dispatcher.session = UnreachableFaradaySession()
    dispatcher.websocket = RecordingWebsocket()

    await dispatcher.run_once(run_message([7]))

    assert dispatcher.websocket.sent[-1]["successful"] is False
    assert await slot_released(dispatcher)


@pytest.mark.asyncio
async def test_dependency_checks_count_toward_the_limit(dispatcher, monkeypatch):
    monkeypatch.setenv("DISPATCHER_MAX_CONCURRENT_RUNS", "2")
    use_custom_cmd(dispatcher, "exit 0")
    checks = count_dependency_checks(dispatcher, monkeypatch)
    namespace = RecordingNamespace(dispatcher)

    await asyncio.gather(
        *(
            namespace.on_run({"workspaces": ["ws"], "execution_ids": [ids], "executor": "custom", "args": {}})
            for ids in range(10)
        )
    )

    # The checks spawn processes too, a RUN flood must not run them past the limit
    assert checks["peak"] == 2
    statuses = run_statuses(namespace)
    assert len([status for status in statuses if status["message"] == "agent busy"]) == 8
    assert len([status for status in statuses if status["successful"] is True]) == 2


@pytest.mark.asyncio
async def test_websocket_dependency_checks_count_toward_the_limit(dispatcher, monkeypatch):
    monkeypatch.setenv("DISPATCHER_MAX_CONCURRENT_RUNS", "2")
    use_custom_cmd(dispatcher, "exit 0")
    checks = count_dependency_checks(dispatcher, monkeypatch)
    dispatcher.websocket = RecordingWebsocket()

    await asyncio.gather(*(dispatcher.run_once(run_message([ids])) for ids in range(10)))

    assert checks["peak"] == 2
    assert len([status for status in dispatcher.websocket.sent if status.get("message") == "agent busy"]) == 8


@pytest.mark.asyncio
async def test_failed_dependency_check_frees_its_slot(dispatcher, monkeypatch):
    monkeypatch.setenv("DISPATCHER_MAX_CONCURRENT_RUNS", "1")
    use_custom_cmd(dispatcher, "exit 0")
    count_dependency_checks(dispatcher, monkeypatch, result=False)
    namespace = RecordingNamespace(dispatcher)

    await namespace.on_run({"workspaces": ["ws"], "execution_ids": [7], "executor": "custom", "args": {}})
    monkeypatch.undo()
    monkeypatch.setenv("DISPATCHER_MAX_CONCURRENT_RUNS", "1")
    await namespace.on_run({"workspaces": ["ws"], "execution_ids": [8], "executor": "custom", "args": {}})

    accepted, failed_check, _, started, final = run_statuses(namespace)
    assert_accepted(accepted)
    assert failed_check["running"] is False
    assert "Missing dependencies" in failed_check["message"]
    assert started["running"] is True
    assert final["execution_ids"] == [8]
    assert final["successful"] is True


@pytest.mark.asyncio
async def test_run_with_unexpected_argument_ends_with_final_status(dispatcher):
    namespace = RecordingNamespace(dispatcher)

    await namespace.on_run({"workspaces": ["ws"], "execution_ids": [7], "executor": "custom", "args": {"nope": 1}})

    (status,) = run_statuses(namespace)
    assert status["running"] is False
    assert status["successful"] is False
    assert "Unexpected argument" in status["message"]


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
        assert join["features"] == ["remote_config", "remote_config_read"]
        assert [e["executor_name"] for e in join["executors"]] == ["custom"]

        _, capabilities = await next_event("agent_capabilities")
        available = [e["repo_name"] for e in capabilities["executors"] if e["available"]]
        assert available == ["nessus"]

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
        # The dispatcher's own manifests are not sent until Faraday can store them per agent
        assert received["agent_manifests"].empty()
    finally:
        await dispatcher.sio.disconnect()
        await runner.cleanup()


class FaradaySocketIO:
    """
    A real Socket.IO server playing Faraday's role, which starts a run when the agent joins. Its long
    ping makes a stuck engineio write loop hang sio.wait() for a minute, instead of a few seconds.
    """

    def __init__(self):
        self.server = socketio.AsyncServer(async_mode="aiohttp", ping_interval=60, ping_timeout=60)
        self.statuses = asyncio.Queue()
        self.sids = []
        self.server.on("join_agent", self.join_agent, namespace="/dispatcher")
        self.server.on("run_status", self.run_status, namespace="/dispatcher")

    async def join_agent(self, sid, data):
        self.sids.append(sid)
        run = {"execution_ids": [7], "workspaces": ["ws"], "executor": "custom", "args": {}}
        await self.server.emit("run", run, to=sid, namespace="/dispatcher")

    async def run_status(self, sid, data):
        await self.statuses.put(json.loads(data))

    async def next_status(self):
        return await asyncio.wait_for(self.statuses.get(), timeout=10)

    async def start(self):
        app = web.Application()
        self.server.attach(app)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        return f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"


# pytest-asyncio runs in strict mode: an async fixture needs its own decorator
@pytest_asyncio.fixture
async def faraday_socketio():
    faraday = FaradaySocketIO()
    yield faraday
    await faraday.runner.cleanup()


@pytest_asyncio.fixture
async def connected_agent(store, monkeypatch, faraday_socketio):
    url = await faraday_socketio.start()
    dispatcher = Dispatcher(None, store=store)
    use_custom_cmd(dispatcher, "sleep 30")

    async def reset_websocket_token():
        return "websocket-token"

    monkeypatch.setattr(dispatcher, "reset_websocket_token", reset_websocket_token)
    dispatcher.sio.register_namespace(DispatcherNamespace(dispatcher=dispatcher, namespace="/dispatcher"))
    await dispatcher.sio.connect(url)
    # What main waits on: the agent is up while it doesn't return
    dispatcher.waiting = asyncio.ensure_future(dispatcher.sio.wait())
    # sio.wait() returns when engineio's read loop ends, after a fixed one second sleep
    dispatcher.engineio_loop = dispatcher.sio.eio.read_loop_task
    assert_accepted(await faraday_socketio.next_status())
    assert "started running" in (await faraday_socketio.next_status())["message"]
    yield dispatcher
    if dispatcher.sio.connected:
        await dispatcher.sio.disconnect()
    await dispatcher.terminate_processes(timeout=5)
    dispatcher.waiting.cancel()


async def assert_agent_stops(agent):
    # Takes a tenth of a second. Disconnecting again from on_disconnect leaves engineio's write loop waiting
    # for a close packet that was already dropped, and the loop ends seconds later on a timeout
    await asyncio.wait_for(asyncio.shield(agent.engineio_loop), timeout=3)
    await asyncio.wait_for(agent.waiting, timeout=10)
    assert not agent.sio.connected


@pytest.mark.asyncio
async def test_sigterm_reports_the_ended_runs_and_stops_the_agent(connected_agent, faraday_socketio):
    await connected_agent.close("SIGTERM")

    # The run whose executor was ended reports it before the agent disconnects
    final = await faraday_socketio.next_status()
    assert final["execution_ids"] == [7]
    assert final["running"] is False
    assert final["successful"] is False
    # The agent stops instead of staying up accepting runs
    await assert_agent_stops(connected_agent)


@pytest.mark.asyncio
async def test_faraday_ending_the_connection_stops_the_agent(connected_agent, faraday_socketio):
    (sid,) = faraday_socketio.sids

    await faraday_socketio.server.disconnect(sid, namespace="/dispatcher")

    await assert_agent_stops(connected_agent)


@pytest.mark.asyncio
async def test_run_after_sigterm_is_rejected(dispatcher):
    use_custom_cmd(dispatcher, "exit 0")
    namespace = RecordingNamespace(dispatcher)

    await dispatcher.close("SIGTERM")
    await namespace.on_run({"workspaces": ["ws"], "execution_ids": [7], "executor": "custom", "args": {}})

    (status,) = run_statuses(namespace)
    assert status["running"] is False
    assert status["successful"] is False
    assert status["message"] == "agent stopping"


@pytest.mark.asyncio
async def test_websocket_run_after_sigterm_is_rejected(dispatcher):
    use_custom_cmd(dispatcher, "exit 0")
    await dispatcher.close("SIGTERM")
    dispatcher.websocket = RecordingWebsocket()

    await dispatcher.run_once(run_message([7]))

    (status,) = dispatcher.websocket.sent
    assert status["successful"] is False
    assert status["message"] == "agent stopping"


def stop_during_dependency_checks(dispatcher, monkeypatch):
    checking = asyncio.Event()

    async def check_cmds():
        checking.set()
        await asyncio.sleep(0.5)
        return True

    monkeypatch.setattr(dispatcher.executors["custom"], "check_cmds", check_cmds)

    async def stop():
        await checking.wait()
        await dispatcher.close("SIGTERM")

    return stop()


@pytest.mark.asyncio
async def test_run_in_its_dependency_checks_on_sigterm_is_rejected(dispatcher, monkeypatch):
    use_custom_cmd(dispatcher, "sleep 30")
    namespace = RecordingNamespace(dispatcher)
    stop = stop_during_dependency_checks(dispatcher, monkeypatch)

    await asyncio.gather(
        namespace.on_run({"workspaces": ["ws"], "execution_ids": [7], "executor": "custom", "args": {}}), stop
    )

    # close() had already ended the executors: this one must not start after it
    accepted, status = run_statuses(namespace)
    assert_accepted(accepted)
    assert status["execution_ids"] == [7]
    assert status["running"] is False
    assert status["message"] == "agent stopping"
    assert await slot_released(dispatcher)


@pytest.mark.asyncio
async def test_websocket_run_in_its_dependency_checks_on_sigterm_is_rejected(dispatcher, monkeypatch):
    use_custom_cmd(dispatcher, "sleep 30")
    dispatcher.websocket = RecordingWebsocket()
    stop = stop_during_dependency_checks(dispatcher, monkeypatch)

    await asyncio.gather(dispatcher.run_once(run_message([7])), stop)

    (status,) = [sent for sent in dispatcher.websocket.sent if sent["action"] == "RUN_STATUS"]
    assert status["message"] == "agent stopping"
    assert await slot_released(dispatcher)


@pytest.mark.asyncio
async def test_executor_spawned_during_sigterm_is_ended(dispatcher, monkeypatch):
    use_custom_cmd(dispatcher, "sleep 30")
    namespace = RecordingNamespace(dispatcher)
    spawn = asyncio.create_subprocess_shell

    async def spawn_while_stopping(*args, **kwargs):
        process = await spawn(*args, **kwargs)
        # stop() ran while the process started, before the dispatcher knew of it
        dispatcher.stopping = True
        return process

    monkeypatch.setattr(dispatcher_module.asyncio, "create_subprocess_shell", spawn_while_stopping)

    await namespace.on_run({"workspaces": ["ws"], "execution_ids": [7], "executor": "custom", "args": {}})

    accepted, status = run_statuses(namespace)
    assert_accepted(accepted)
    assert status["message"] == "agent stopping"
    assert await slot_released(dispatcher)


@pytest.mark.parametrize("value", ["false", "T", True])
def test_config_accepts_the_enabled_values_of_the_executor(value):
    control_executors(
        "executors", {"x": {"cmd": "exit 0", "max_size": 65536, "varenvs": {}, "params": {}, "enabled": value}}
    )


@pytest.mark.parametrize("value", ["yes", "on", "1", 1, 0])
def test_config_rejects_enabled_values_the_executor_rejects(value):
    executor = {"cmd": "exit 0", "max_size": 65536, "varenvs": {}, "params": {}, "enabled": value}
    with pytest.raises(ValueError, match="enabled"):
        control_executors("executors", {"x": executor})
