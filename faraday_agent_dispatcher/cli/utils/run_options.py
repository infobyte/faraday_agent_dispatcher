"""
Settings that `faraday-dispatcher run` accepts as options or environment variables,
so a dispatcher can be started without running the config wizard first.
"""

import socket
from dataclasses import dataclass
from typing import Dict, Optional
from urllib.parse import urlparse

import click

from faraday_agent_dispatcher import config
from faraday_agent_dispatcher.cli.utils.model_load import url_setting
from faraday_agent_dispatcher.config import Sections
from faraday_agent_dispatcher.config_store import ConfigStore, load_config, persist_config
from faraday_agent_dispatcher.utils.control_values_utils import control_dispatcher_id


@dataclass
class RunOptions:
    url: Optional[str] = None
    agent_token: Optional[str] = None
    name: Optional[str] = None
    ssl_cert: Optional[str] = None
    ssl_ignore: Optional[bool] = None
    remote_config: Optional[bool] = None

    def any(self) -> bool:
        return any(value is not None for value in vars(self).values())


def validate_url(ctx, param, value):
    if value is None:
        return value
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise click.BadParameter(f"must be an http(s) URL, like https://faraday.example.com, got {value}")
    return value


def validate_dispatcher_id(ctx, param, value):
    if value is None:
        return value
    try:
        control_dispatcher_id("dispatcher id", value)
    except ValueError as e:
        raise click.BadParameter(str(e))
    return value


def apply_server_url(server: Dict, url: str):
    url_info = url_setting(url)
    server["host"] = url_info["url_name"]
    server["ssl"] = url_info["check_ssl"]
    server["api_port"] = url_info["api_port"]
    server["websocket_port"] = url_info["websocket_port"]
    base_route = url_info["url_path"].strip("/")
    if base_route:
        server["base_route"] = base_route
    else:
        # A previous base route would point the new URL to a wrong path
        server.pop("base_route", None)


def apply_run_options(store: ConfigStore, options: RunOptions, config_existed: bool):
    """
    Apply the options over the stored config and persist them, so the next run
    does not need them. On a new config the agent is named after the hostname.
    """
    load_config(store)
    server = config.instance.setdefault(Sections.SERVER, {})
    agent = config.instance.setdefault(Sections.AGENT, {})

    if options.url is not None:
        apply_server_url(server, options.url)
    if options.ssl_cert is not None:
        server["ssl_cert"] = options.ssl_cert
    if options.ssl_ignore is not None:
        server["ssl_ignore"] = options.ssl_ignore
    if options.agent_token is not None:
        config.instance.setdefault(Sections.TOKENS, {})["agent"] = options.agent_token
    if options.remote_config is not None:
        agent["remote_config"] = options.remote_config
    if options.name is not None:
        agent["agent_name"] = options.name
    elif not config_existed:
        agent["agent_name"] = socket.gethostname()

    # Do not persist an invalid config
    config.control_config()
    persist_config(store)
