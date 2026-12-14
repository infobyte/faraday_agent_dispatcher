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

"""Console script for faraday_agent_dispatcher."""

import os
import signal
import sys

import click
import asyncio

from aiohttp import ClientSession

from faraday_agent_dispatcher.cli.wizard import Wizard, DEFAULT_PAGE_SIZE
from faraday_agent_dispatcher.dispatcher import Dispatcher, DispatcherNamespace
from faraday_agent_dispatcher import config, __version__
from faraday_agent_dispatcher.config_store import ConfigStore, SqliteStore, YamlStore
from faraday_agent_dispatcher.cli.utils.run_options import (
    RunOptions,
    apply_run_options,
    validate_dispatcher_id,
    validate_url,
)
from faraday_agent_dispatcher.utils.text_utils import Bcolors
import faraday_agent_dispatcher.logger as logging
from pathlib import Path

CONTEXT_SETTINGS = dict(help_option_names=["-h", "--help"])


@click.group(context_settings=CONTEXT_SETTINGS)
@click.version_option(__version__, "-v", "--version")
def cli():
    pass


def default_db_file(config_filepath) -> Path:
    """Next to the -c file, so agents started with different config files do not share a database"""
    if config_filepath is None:
        return config.DB_FILENAME
    path = Path(config_filepath)
    return path / "dispatcher.db" if path.is_dir() else path.with_suffix(".db")


def build_store(config_filepath, use_db: bool, db_file, logger) -> ConfigStore:
    yaml_filepath = Path(config_filepath) if config_filepath else Path(config.CONFIG_FILENAME)
    if not use_db and db_file is None:
        return YamlStore(yaml_filepath)
    store = SqliteStore(Path(db_file) if db_file else default_db_file(config_filepath), import_from=yaml_filepath)
    if config_filepath is not None and not store.is_empty():
        logger.warning(
            f"The database {store.location} already holds a configuration, "
            f"ignoring the config file {config_filepath}"
        )
    return store


def config_exists(store: ConfigStore) -> bool:
    if isinstance(store, YamlStore):
        return config.yaml_config_exists(store.path)
    return not store.is_empty() or config.yaml_config_exists(store.import_from)


def process_config_file(config_filepath, use_db: bool, db_file, logger, bootstrap: bool = False) -> ConfigStore:
    """With bootstrap, a missing config is created from the example config instead of exiting"""
    store = build_store(config_filepath, use_db, db_file, logger)
    if bootstrap:
        return store
    if isinstance(store, YamlStore):
        if config_filepath is None and not os.path.exists(config.CONFIG_FILENAME):
            logger.info(
                "Config file doesn't exist. Run the command " "`faraday-dispatcher config-wizard` to create one"
            )
            exit(1)
    elif store.is_empty() and not config.yaml_config_exists(store.import_from):
        logger.info(
            "The database is empty and there is no config file to import. Run the command "
            "`faraday-dispatcher config-wizard --use-db` to create one"
        )
        exit(1)
    return store


async def main(
    config_file, logger, token, use_db=False, db_file=None, run_options: RunOptions = None, dispatcher_id=None
):
    run_options = run_options or RunOptions()
    store = process_config_file(config_file, use_db, db_file, logger, bootstrap=run_options.url is not None)

    async with ClientSession(raise_for_status=True, trust_env=True) as session:
        try:
            if run_options.any():
                apply_run_options(store, run_options, config_existed=config_exists(store))
            if isinstance(store, SqliteStore):
                store.import_config()
            dispatcher = Dispatcher(session, store=store)
        except ValueError as ex:
            print(f"{Bcolors.FAIL}Error configuring dispatcher: " f"{Bcolors.BOLD}{str(ex)}{Bcolors.ENDC}")
            print(f"Try checking your config located at {Bcolors.BOLD}" f"{store.location}{Bcolors.ENDC}")
            return 1

        loop = asyncio.get_event_loop()
        for signame in ("SIGINT", "SIGTERM"):
            loop.add_signal_handler(
                getattr(signal, signame),
                lambda signame=signame: asyncio.ensure_future(dispatcher.close(signame)),
            )

        await dispatcher.register(token, dispatcher_id)
        if dispatcher.stopping:
            # Stopped while registering: close() had no connection to end, so don't open one
            return 0 if dispatcher.sigterm_received else 1
        namespace = DispatcherNamespace(namespace="/dispatcher")
        namespace.dispatcher = dispatcher
        dispatcher.sio.register_namespace(namespace)
        schema = "http"
        if dispatcher.api_ssl_enabled:
            schema = "https"
        uri = f"{schema}://{namespace.dispatcher.host}:{namespace.dispatcher.websocket_port}"
        logger.info(f"Trying to connect to: {uri}")

        try:
            await dispatcher.sio.connect(uri)
            # Stopped during the handshake, before there was a connection to end: stop() below ends it
            if not dispatcher.stopping:
                await dispatcher.sio.wait()
        finally:
            # A disconnection also ends the dispatcher, through the same stop as a signal
            await dispatcher.stop("disconnected")

    return 0 if dispatcher.sigterm_received else 1


@click.command(help="faraday-dispatcher run")
@click.option("-c", "--config-file", default=None, help="Path to config ini file")
@click.option("--logdir", default="~", help="Path to logger directory")
@click.option(
    "--log-level",
    default="info",
    help="Log level set = " "[notset|debug|info|warning|error|critical]",
)
@click.option(
    "--debug",
    is_flag=True,
    default=False,
    help="Set debug logging, overrides --log-level option",
)
@click.option("--token", help="Registration token from Faraday server")
@click.option(
    "--url",
    envvar="FARADAY_URL",
    callback=validate_url,
    help="Faraday server URL, like https://faraday.example.com:5985/base_route. "
    "Sets host, ports, ssl and base route [env: FARADAY_URL]",
)
@click.option(
    "--agent-token",
    envvar="FARADAY_AGENT_TOKEN",
    help="Agent token already issued by Faraday, skips the registration [env: FARADAY_AGENT_TOKEN]",
)
@click.option(
    "--name",
    envvar="FARADAY_AGENT_NAME",
    help="Agent name used when registering, defaults to the hostname for a new config [env: FARADAY_AGENT_NAME]",
)
@click.option(
    "--ssl-cert",
    envvar="FARADAY_SSL_CERT",
    type=click.Path(dir_okay=False),
    help="CA certificate to verify the Faraday server [env: FARADAY_SSL_CERT]",
)
@click.option(
    "--ssl-ignore/--no-ssl-ignore",
    envvar="FARADAY_SSL_IGNORE",
    default=None,
    help="Skip the Faraday server certificate verification [env: FARADAY_SSL_IGNORE]",
)
@click.option(
    "--remote-config/--no-remote-config",
    envvar="FARADAY_REMOTE_CONFIG",
    default=None,
    help="Let Faraday create, update and delete this agent's executors, disabled by default "
    "[env: FARADAY_REMOTE_CONFIG]",
)
@click.option(
    "--dispatcher-id",
    envvar="FARADAY_DISPATCHER_ID",
    callback=validate_dispatcher_id,
    help="Id shown by Faraday's agent wizard, so the registration (--token) claims the agent created there. "
    "It's not saved [env: FARADAY_DISPATCHER_ID]",
)
@click.option(
    "--use-db",
    is_flag=True,
    default=False,
    help="Store the configuration in a SQLite database instead of the yaml config file. "
    "On first use, the config file (-c or the default one) is imported and left untouched",
)
@click.option(
    "--db-file",
    default=None,
    type=click.Path(dir_okay=False),
    help=f"Path to the SQLite database, implies --use-db [default: {config.DB_FILENAME}]",
)
def run(
    config_file,
    logdir,
    log_level,
    debug,
    token=None,
    url=None,
    agent_token=None,
    name=None,
    ssl_cert=None,
    ssl_ignore=None,
    remote_config=None,
    dispatcher_id=None,
    use_db=False,
    db_file=None,
):
    logger = setting_logger(debug, log_level, logdir)
    run_options = RunOptions(
        url=url,
        agent_token=agent_token,
        name=name,
        ssl_cert=ssl_cert,
        ssl_ignore=ssl_ignore,
        remote_config=remote_config,
    )
    try:
        exit_code = asyncio.run(main(config_file, logger, token, use_db, db_file, run_options, dispatcher_id))
    except KeyboardInterrupt:
        sys.exit(0)
    except Exception as e:
        logger.debug("Error running the dispatcher", exc_info=e)
        raise
    sys.exit(exit_code)


def setting_logger(debug, log_level, logdir):
    logging.reset_logger(logdir)
    if debug:
        logging_level = logging.get_level("debug")
    else:
        logging_level = logging.get_level(log_level)
    logging.set_logging_level(logging_level)
    logger = logging.get_logger()
    return logger


@click.command(help="faraday-dispatcher config_wizard")
@click.option("-c", "--config-filepath", default=None, help="Path to config ini file")
@click.option("--logdir", default="~", help="Path to logger directory")
@click.option(
    "--log-level",
    default="info",
    help="Log level set = " "[notset|debug|info|warning|error|critical]",
)
@click.option(
    "--debug",
    is_flag=True,
    default=False,
    help="Set debug logging, overrides --log-level option",
)
@click.option(
    "-p",
    "--page-size",
    default=DEFAULT_PAGE_SIZE,
    type=click.types.IntRange(2, 20),
    help="Size of paged options",
)
@click.option(
    "--use-db",
    is_flag=True,
    default=False,
    help="Store the configuration in a SQLite database instead of the yaml config file. "
    "On first use, the config file (-c or the default one) is imported and left untouched",
)
@click.option(
    "--db-file",
    default=None,
    type=click.Path(dir_okay=False),
    help=f"Path to the SQLite database, implies --use-db [default: {config.DB_FILENAME}]",
)
def config_wizard(config_filepath, logdir, log_level, debug, page_size, use_db=False, db_file=None):
    logger = setting_logger(debug, log_level, logdir)

    if use_db or db_file is not None:
        wizard = Wizard(store=build_store(config_filepath, use_db, db_file, logger))
    else:
        config_filepath = config_filepath or config.CONFIG_FILENAME
        wizard = Wizard(Path(config_filepath))
    wizard.PAGE_SIZE = page_size

    asyncio.run(wizard.run())


cli.add_command(config_wizard)
cli.add_command(run)

if __name__ == "__main__":
    cli()
