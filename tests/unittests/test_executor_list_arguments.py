import json
from types import SimpleNamespace

import pytest

from faraday_agent_dispatcher.static.executors.official import naabu, nmap, subfinder

# create_process passes list arguments as JSON, and the list validation lets numbers through
PORTS = json.dumps([80, "443", "8000-8100"])
HOSTS = json.dumps([3232235777, "10.0.0.1"])


def test_nmap_port_list_with_numbers(monkeypatch):
    monkeypatch.setenv("EXECUTOR_CONFIG_PORT_LIST", PORTS)

    cmd = nmap.command_create(["10.0.0.1"])

    assert cmd[cmd.index("-p") + 1] == "80,443,8000-8100"


def test_nmap_targets_with_numbers(monkeypatch):
    monkeypatch.setenv("EXECUTOR_CONFIG_TARGET", HOSTS)
    monkeypatch.delenv("EXECUTOR_CONFIG_PORT_LIST", raising=False)
    ran = []

    def run(cmd, **kwargs):
        ran.append(cmd)
        return SimpleNamespace(stdout="")

    class Plugin:
        def __init__(self, **kwargs):
            pass

        def parseOutputString(self, output):
            pass

        def get_json(self):
            return "{}"

    monkeypatch.setattr(nmap.subprocess, "run", run)
    monkeypatch.setattr(nmap, "NmapPlugin", Plugin)
    monkeypatch.setattr(nmap, "get_common_parameters", lambda: SimpleNamespace(to_plugin_kwargs=lambda: {}))

    nmap.main()

    (cmd,) = ran
    assert cmd[cmd.index("--") + 1 :] == ["3232235777", "10.0.0.1"]


@pytest.mark.parametrize(
    "module, variable, list_file",
    [
        (naabu, "EXECUTOR_CONFIG_NAABU_HOST_LIST", "hosts.txt"),
        (subfinder, "EXECUTOR_CONFIG_SUBFINDER_DOMAIN_LIST", "domains.txt"),
    ],
)
def test_list_file_with_numbers(module, variable, list_file, monkeypatch, tmp_path):
    monkeypatch.setenv(variable, HOSTS)

    module.build_command(tmp_path / "output.json")

    assert (tmp_path / list_file).read_text() == "3232235777\n10.0.0.1"
