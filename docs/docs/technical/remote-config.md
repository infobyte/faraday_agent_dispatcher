# Managing executors from Faraday

A running dispatcher can create, update, enable, disable and delete its
executors when Faraday asks it to, without a restart. Every change is saved to
the dispatcher's configuration (the yaml file, or the database with `--use-db`).
The configuration, including the executors' secrets, is kept by the dispatcher
only.

Remote configuration is disabled by default. Enable it with `remote_config` in the
agent section, or start the dispatcher with `--remote-config` (or
`FARADAY_REMOTE_CONFIG=true`), which saves it to the configuration:

```yaml
agent:
  agent_name: scanner-01
  remote_config: true
```

If several Faraday instances share the same Socket.IO message queue, as cloud
tenants sharing a Redis do, keep it disabled until your Faraday includes
faradaysec/faraday#8557. Before that fix every instance publishes on the same
channel, so the executors' environment variables that Faraday sends would be
visible to anything that can read that queue. A Faraday with a message queue of
its own is not affected.

## Rules

- Only executors based on an official manifest (`repo_name`) can be created
  from Faraday. Custom command executors can only be configured with the wizard.
- Only the environment variables declared by the executor's manifest are
  accepted. On a custom command executor, Faraday can only change `enabled`.
- Faraday only receives the names of the environment variables, except for the
  ones the executor's manifest explicitly marks as not sensitive
  (`"sensitive": false` in `environment_variables_metadata`), whose values it can
  read. A variable without that mark is sensitive.
- Creating an executor runs its dependency checks, and fails if the tool is not
  installed in the agent's host.
- A disabled executor is still announced to Faraday (Faraday deletes the
  executors that are not announced, together with their schedules and
  executions), and runs targeting it are rejected.

## Protocol

All the events use the `/dispatcher` Socket.IO namespace.

| Direction | Event | When |
|---|---|---|
| Dispatcher → Faraday | `join_agent` | On connection, and after each executor change |
| Dispatcher → Faraday | `agent_capabilities` | After `join_agent`, if remote config is enabled |
| Faraday → Dispatcher | `executor_config` | To change an executor, or read its non-sensitive variables |
| Dispatcher → Faraday | `executor_config_status` | Result of each `executor_config` |

### `join_agent`

The existing payload, with these additions:

```json
{
  "action": "JOIN_AGENT",
  "token": "<websocket token>",
  "features": ["remote_config", "remote_config_read"],
  "executors": [
    {
      "executor_name": "nessus_prod",
      "args": {"...": "..."},
      "tool": "nessus",
      "category": ["..."],
      "website": "",
      "enabled": true,
      "varenvs_set": ["NESSUS_PASSWORD", "NESSUS_URL", "NESSUS_USERNAME"]
    }
  ]
}
```

`features` is only present when remote config is enabled. Faraday should only
offer the remote wizard to agents announcing `remote_config`, and only send a
`read` to agents announcing `remote_config_read`.

### `agent_capabilities`

```json
{
  "version": "3.9.1",
  "executors": [{"repo_name": "nessus", "available": true}]
}
```

`executors` lists every tool the agent knows, and `available` is the result of
its manifest's dependency checks in the agent's host. Faraday serves the
manifests itself (`GET /_api/v3/agents/get_manifests?agent_version=<version>`).
The manifests bundled only with the dispatcher are not sent, so Faraday can only
offer the tools it has a manifest for, until those manifests are released in
the parameters types (faradaysec/cloud/faraday_agent_parameters_types#54).

### `executor_config`

```json
{"request_id": "<id>", "action": "create", "name": "nessus_prod", "repo_name": "nessus",
 "varenvs": {"NESSUS_URL": "https://nessus:8834"}, "enabled": true}
{"request_id": "<id>", "action": "update", "name": "nessus_prod",
 "varenvs": {"NESSUS_PASSWORD": "new", "NESSUS_USERNAME": null}, "enabled": false}
{"request_id": "<id>", "action": "delete", "name": "nessus_prod"}
{"request_id": "<id>", "action": "read", "name": "burp_prod"}
```

On `update`, the given `varenvs` are merged with the current ones and a `null`
value removes the variable.

### `executor_config_status`

```json
{"request_id": "<id>", "successful": false, "message": "Missing dependencies for nessus in this agent's host"}
```

On success, a new `join_agent` with the updated executors follows, except after
a `read`, which changes nothing. A successful `read` adds the values of the
executor's non-sensitive environment variables:

```json
{"request_id": "<id>", "successful": true, "message": "Executor burp_prod read",
 "varenvs": {"BURP_HOST": "https://burp:1337"}}
```

`varenvs` only holds the variables listed in the manifest's
`environment_variables` with an explicit `"sensitive": false` in its
`environment_variables_metadata`. A manifest without that field, and a custom
command executor, return no variables.
