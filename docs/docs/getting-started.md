# Getting started

## Requirements

### Hardware requirements

| Resource | Minimum | Recommended |
|----------|---------|-------------|
| CPU | 1 core | 2+ cores |
| RAM | 512 MB | 1 GB |
| Disk | 100 MB (base install) | 1 GB+ (with security tools) |

!!! note
    These are the requirements for the dispatcher itself. The actual resource usage
    will depend on the executors you run (e.g., Nmap, Nessus, OpenVAS). Each security
    tool has its own resource requirements that should be considered separately.

!!! note
    If you use the Docker image with all pre-installed security tools (based on Kali Linux),
    you will need at least 2 GB of disk space.

### Software requirements

- **Python** >= 3.11, as Faraday (3.11, 3.12, 3.13 and 3.14 officially tested)
- **pip** (Python package manager)
- **Faraday Server** running and accessible via network
- **Connectivity** to the Faraday Server REST API and WebSocket ports

### Supported operating systems

- Linux (recommended)
- macOS
- Windows (with Python 3.11+)
- Docker (Python 3.13-slim or Kali Linux based images available)

## Install

=== "pip"
    ```shell
    $ pip install faraday_agent_dispatcher
    ```

=== "git"
    ```shell
    $ git clone https://github.com/infobyte/faraday_agent_dispatcher.git
    $ cd faraday_agent_dispatcher
    $ pip install .
    ```

## Configure your agent

The dispatcher can be configured with the `wizard` command: <!--Add link to proper page-->

```shell
$ faraday-dispatcher config-wizard
```

The wizard will ask for which configuration you would set, the
 [agent configuration](#agent-configuration) or the
 [executors configuration](#executors-configuration).

### Agent configuration

The proper configuration differ if you want to use SSL connection with your
 [Faraday][faraday] server. When using SSL you can use a self-signed certificate!

Examples:

=== "https"
    !!! example
        $ **faraday-dispatcher config-wizard**  
        Do you want to edit the [A]gent or the [E]xecutors? Do you want to [Q]uit?  
         (A, E, Q) [Q]: **A**  
        _Section: server_  
        host [127.0.0.1]:  
        ssl [Y/n]:  
        api_port [443]:  
        websocket_port [443]:  
        ssl_ignore [y/N]: **N**  
        _Section: agent_  
        agent_name [agent]: **sslAgent**  
        Do you want to edit the [A]gent or the [E]xecutors? Do you want to [Q]uit?  
         (A, E, Q) [Q]: **Q**  

=== "http"
    !!! example
        $ **faraday-dispatcher config-wizard**  
        Do you want to edit the [A]gent or the [E]xecutors? Do you want to [Q]uit?  
         (A, E, Q) [Q]: **A**  
        _Section: server_  
        host [127.0.0.1]:  
        ssl [True]: **False**  
        api_port [5985]:  
        websocket_port [9000]:  
        _Section: agent_  
        agent_name [agent]: **sslFalseAgent**  
        Do you want to edit the [A]gent or the [E]xecutors? Do you want to [Q]uit?  
        (A, E, Q) [Q]: **Q**  

        !!! warning
            We stronglly recommend to use `https` if not using within localhost

### Executors configuration

When adding an executor you can set an executor with minimum configuration,
 which ones we maintain, call as official executor; or your own custom
 executors.

In the next examples, you can see how to add a nessus executor, both as an
official and custom executor:

=== "Official"
    ???+ example
        $ **faraday-dispatcher config-wizard**  
        Do you want to edit the [A]gent or the [E]xecutors? Do you want to  
        [Q]uit? (A, E, Q) [Q]: **E**  
        The actual configured executors are: _[]_  
        Do you want to [A]dd, [M]odify or [D]elete an executor? Do you want to  
        [Q]uit? (A, M, D, Q) [Q]: **A**  
        Name: **official**  
        Is a custom executor? [y/N]: **N**  
        The executors are:  
        _1: arachni_  
        _2: burp_  
        _3: crackmapexec_  
        _4: gvm_openvas_  
        _5: insightvm_  
        _6: nessus_  
        _7: nikto2_  
        _8: nmap_  
        _9: nuclei_  
        _10: openvas_legacy_  
        _+: Next page_  
        _Q: Don't choose_  
        Choose one: **6**  
        Environment variable NESSUS_USERNAME value: **username**  
        Environment variable NESSUS_PASSWORD value: **password**  
        Environment variable NESSUS_URL value: **https://nessus_url.com**  
        New repository executor added  
        The actual configured executors are: _['official']_  
        Do you want to [A]dd, [M]odify or [D]elete an executor? Do you want to  
        [Q]uit? (A, M, D, Q) [Q]: **Q**  
        Do you want to edit the [A]gent or the [E]xecutors? Do you want to  
        [Q]uit? (A, E, Q) [Q]: **Q**  

=== "Custom"
    ???+ example
        $ **faraday-dispatcher config-wizard**  
        Do you want to edit the [A]gent or the [E]xecutors? Do you want to
        [Q]uit? (A, E, Q) [Q]: **E**  
        The actual configured executors are: _[]_  
        Do you want to [A]dd, [M]odify or [D]elete an executor? Do you want to
        [Q]uit? (A, M, D, Q) [Q]: **A**  
        Name: **custom**  
        Is a custom executor? [y/N]: **Y**  
        Command to execute [exit 1]: **python3
        {REPO_FOLDER}/faraday_agent_dispatcher/static/executors/official/nessus.py**  
        The actual custom executor's environment variables are: _[]_  
        Do you want to [A]dd, [M]odify or [D]elete an environment variable? Do you
         want to [Q]uit? (A, M, D, Q) [Q]: **A**  
        Environment variable name: **NESSUS_USERNAME**  
        Environment variable value: **username**  
        The actual custom executor's environment variables are: __['nessus_username']__  
        Do you want to [A]dd, [M]odify or [D]elete an environment variable? Do you
         want to [Q]uit? (A, M, D, Q) [Q]: **A**  
        Environment variable name: **NESSUS_PASSWORD**  
        Environment variable value: **password**  
        The actual custom executor's environment variables are: _['nessus_username',
         'nessus_password']_  
        Do you want to [A]dd, [M]odify or [D]elete an environment variable? Do you
         want to [Q]uit? (A, M, D, Q) [Q]: **A**  
        Environment variable name: **NESSUS_URL**  
        Environment variable value: **https://nessus_url.com**  
        The actual custom executor's environment variables are: _['nessus_username',
         'nessus_password', 'nessus_url']_  
        Do you want to [A]dd, [M]odify or [D]elete an environment variable? Do you
         want to [Q]uit? (A, M, D, Q) [Q]: **Q**  
        The actual custom executor's arguments are: _[]_  
        Do you want to [A]dd, [M]odify or [D]elete an argument? Do you want to
         [Q]uit? (A, M, D, Q) [Q]: **A**  
        Argument name: **NESSUS_SCAN_NAME**  
        Is mandatory? [y,N]: **N**  
        The actual custom executor's arguments are: _['nessus_scan_name']_  
        Do you want to [A]dd, [M]odify or [D]elete an argument? Do you want to
         [Q]uit? (A, M, D, Q) [Q]: **A**  
        Argument name: **NESSUS_URL**  
        Is mandatory? [y,N]: **N**  
        The actual custom executor's arguments are: _['nessus_scan_name',
         'nessus_url']_  
        Do you want to [A]dd, [M]odify or [D]elete an argument? Do you want to
         [Q]uit? (A, M, D, Q) [Q]: **A**  
        Argument name: **NESSUS_SCAN_TARGET**  
        Is mandatory? [y,N]: **Y**  
        The actual custom executor's arguments are: _['nessus_scan_name',
        'nessus_url', 'nessus_scan_target']_  
        Do you want to [A]dd, [M]odify or [D]elete an argument? Do you want to
         [Q]uit? (A, M, D, Q) [Q]: **A**  
        Argument name: **NESSUS_SCAN_TEMPLATE**  
        Is mandatory? [y,N]: **N**  
        The actual custom executor's arguments are: _['nessus_scan_name',
        'nessus_url', 'nessus_scan_target', 'nessus_scan_template']_  
        Do you want to [A]dd, [M]odify or [D]elete an argument? Do you want to
         [Q]uit? (A, M, D, Q) [Q]: **Q**  
        The actual configured executors are: _['custom']_  
        Do you want to [A]dd, [M]odify or [D]elete an executor? Do you want to
         [Q]uit? (A, M, D, Q) [Q]: **Q**  
        Do you want to edit the [A]gent or the [E]xecutors? Do you want to [Q]uit?
         (A, E, Q) [Q]: **Q**  

        !!! warning
            Compared to the official executor example, this is more complex and
            ask for both arguments and configuration environment variables. We
            strongly recommend to read the [custom][custom] executors technical
            section

If you want to know how the executors work, you can check [their][executors]
technical section.

## Running the agent

### Start the agent

The first time you run an agent, you need a token provided by the server
That required token can be taken from the http(s)://__{faraday_server_host}__/#/admin/agents

For example in:

![token_example](images/token.png)

Your token is: _225230_

The dispatcher can be executed with the `run` command, passing this token as an option: <!--Add link to proper
page-->

```shell
$ faraday-dispatcher run --token={TOKEN}
```

???+ success "Expected output"
    The expected output when the dispatcher run command is as follows
    ```shell
    $ faraday-dispatcher run
    INFO - token_registration_url: {faraday_host}/_api/v3/ws/agent2/agent_registration
    INFO - Registered successfully
    INFO - Connection to Faraday server succeeded
    ```

???+ warning
    The token is only needed the first time you run an agent, afterward you can run it without the option, as:
    ```shell
    $ faraday-dispatcher run
    ```

### Start the agent without the wizard

The server settings can be passed to `run` directly, so the agent can be started
without running the config wizard first:

```shell
$ faraday-dispatcher run --url https://faraday.example.com --token={TOKEN}
```

If there is no configuration yet, a new one is created and the agent is named
after the hostname. The options are saved, so afterwards you can run it
without them.

| Option | Environment variable | Description |
|---|---|---|
| `--url` | `FARADAY_URL` | Faraday server URL, such as `https://faraday.example.com:5985/base_route`. Sets the host, ports, ssl and base route |
| `--agent-token` | `FARADAY_AGENT_TOKEN` | Token of an agent already created in Faraday (64 characters). The agent does not register |
| `--name` | `FARADAY_AGENT_NAME` | Agent name used when registering. Defaults to the hostname for a new configuration |
| `--ssl-cert` | `FARADAY_SSL_CERT` | CA certificate to verify the Faraday server |
| `--ssl-ignore` / `--no-ssl-ignore` | `FARADAY_SSL_IGNORE` | Skip the Faraday server certificate verification |
| `--remote-config` / `--no-remote-config` | `FARADAY_REMOTE_CONFIG` | Let Faraday create, update and delete this agent's executors, disabled by default. See [Managing executors from Faraday](technical/remote-config.md) |
| `--dispatcher-id` | `FARADAY_DISPATCHER_ID` | Id shown by Faraday's agent wizard (22 characters). On registration, the agent created in the wizard is claimed, with its name and description. It's single-use and not saved |

???+ note
    The registration token (`--token`) has no environment variable: Faraday rotates
    it, so it is only valid for the first run. For containers, use `FARADAY_AGENT_TOKEN`.

When the agent is created with Faraday's wizard, the wizard shows the command to
run, with the registration token, the agent's `--dispatcher-id` and
`--remote-config`, so its executors can be managed from Faraday:

```shell
$ faraday-dispatcher run --url https://faraday.example.com --token={TOKEN} --dispatcher-id={ID} --remote-config
```

If Faraday answers that the id is unknown or already used, generate a new
command with the wizard.

### Storing the configuration in a database

By default the configuration is stored in `~/.faraday/config/dispatcher.yaml`
(or the file passed with `-c`). Alternatively, it can be stored in a SQLite
database by adding the `--use-db` option to both `run` and `config-wizard`:

```shell
$ faraday-dispatcher config-wizard --use-db
$ faraday-dispatcher run --use-db
```

The database is created at `~/.faraday/config/dispatcher.db`, readable only by
its owner. With `-c`, it is created next to that file instead (`-c agent.yaml`
uses `agent.db`), so agents started with different config files do not share it.
Use `--db-file PATH` to choose another location (it implies `--use-db`).

The first time `run` uses the database, the yaml configuration (the `-c` file or
the default one) is imported into it. `config-wizard` only writes the database
when you save. The yaml file is not modified, so you can go
back by running without `--use-db`. From then on, the database is the source of
truth: a `-c` file passed along a database that already holds a configuration is
ignored, with a warning.

### Running an executor from faraday

1. Go to https://__{faraday_server_host}__/automation/agents
   ![Executor view](images/agent_example.png)
2. Click the green play bottom in the agent
3. Select the executor, fill the arguments
   ![Executor view](images/executor_example.png)
4. Click `Run`

???+ success "Expected output"
    ```shell
    INFO - Parsing data: {"execution_ids": [XX], "agent_id": XX, "workspaces": [{WORKSPACE_NAME}], "action": "RUN",
"executor": "nmapOfficial", "args": {EXECUTOR_ARGS},
"plugin_args": {"ignore_info": true, "resolve_hotname": true}}
    INFO - Running {EXECUTOR_NAME} executor
    [Executor data]
    INFO - Executor {EXECUTOR_NAME} finished successfully
    ```

???+ Fail "Error output"
    ```shell
    INFO - Parsing data: {"execution_ids": [XX], "agent_id": XX, "workspaces": [{WORKSPACE_NAME}], "action": "RUN",
"executor": "nmapOfficial", "args": {EXECUTOR_ARGS},
"plugin_args": {"ignore_info": true, "resolve_hotname": true}}
    INFO - Running {EXECUTOR_NAME} executor
    [Executor data and errors]
    WARNING - Executor {EXECUTOR_NAME} finished with exit code 1
    ```

### Concurrent runs

An agent runs up to 10 executors at the same time. Each run counts from its dependency checks until its
executor ends. A run that arrives while the agent is full is not queued: it fails at once in Faraday with the
message `agent busy`, scheduled runs included, and it isn't retried.

To change the limit, set the `DISPATCHER_MAX_CONCURRENT_RUNS` environment variable before starting the agent
(with docker, `-e DISPATCHER_MAX_CONCURRENT_RUNS=20`). Values below 1 count as 1, and a value that isn't a
number keeps the default of 10.

A run shows as running in Faraday as soon as the agent accepts it, before checking the executor's
dependencies.

When the agent stops or loses the connection with Faraday, it ends the executors still running: they get
`SIGTERM`, and `SIGKILL` 5 seconds later if they haven't stopped.

- On `SIGTERM` or `SIGINT` (Ctrl-C) the agent rejects new runs with the message `agent stopping`, waits up to
  5 seconds for the runs it ended to report their final status, disconnects and exits with code 0. While it's
  still starting, it exits without connecting once the registration step returns.
- When the connection is lost (Faraday ends it, or the network drops), the agent can't report anymore: Faraday
  closes the runs it had as running with the message `Execution terminated due to agent disconnection.`, even
  one whose executor had just finished. The agent exits with code 1 instead of reconnecting, so its supervisor
  (systemd, Docker's restart policy) starts it again.

[faraday]: https://github.com/infobyte/faraday
[executors]: technical/agents.md#executors
[custom]: technical/agents.md#custom-executors
