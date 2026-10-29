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

Until faradaysec/faraday#8557 is deployed in your Faraday, keep it disabled: the
executors' environment variables would travel through a channel that Faraday
does not isolate yet.

## Rules

- Only executors based on an official manifest (`repo_name`) can be created
  from Faraday. Custom command executors can only be configured with the wizard.
- Only the environment variables declared by the executor's manifest are
  accepted. On a custom command executor, Faraday can only change `enabled`.
- Environment variable values are never sent back to Faraday. Faraday only
  receives their names.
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
| Dispatcher → Faraday | `agent_manifests` | After `agent_capabilities` |
| Faraday → Dispatcher | `executor_config` | To change an executor |
| Dispatcher → Faraday | `executor_config_status` | Result of each `executor_config` |

### `join_agent`

The existing payload, with these additions:

```json
{
  "action": "JOIN_AGENT",
  "token": "<websocket token>",
  "features": ["remote_config"],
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
offer the remote wizard to agents announcing `remote_config`.

### `agent_capabilities`

```json
{
  "version": "3.9.1",
  "executors": [{"repo_name": "nessus", "available": true}],
  "manifests_digest": "<sha256>",
  "manifests_count": 177
}
```

`available` is the result of the manifest's dependency checks in the agent's
host. Faraday serves the released manifests itself
(`GET /_api/v3/agents/get_manifests?agent_version=<version>`).

### `agent_manifests`

The manifests bundled with the dispatcher that are not in the released
parameters types. They are split in several messages, below Socket.IO's default
1MB message limit. Each message can be stored on its own:

```json
{
  "version": "3.9.1",
  "manifests_digest": "<sha256>",
  "part": 1,
  "parts": 3,
  "manifests": {"<repo_name>": {"...": "manifest"}}
}
```

### `executor_config`

```json
{"request_id": "<id>", "action": "create", "name": "nessus_prod", "repo_name": "nessus",
 "varenvs": {"NESSUS_URL": "https://nessus:8834"}, "enabled": true}
{"request_id": "<id>", "action": "update", "name": "nessus_prod",
 "varenvs": {"NESSUS_PASSWORD": "new", "NESSUS_USERNAME": null}, "enabled": false}
{"request_id": "<id>", "action": "delete", "name": "nessus_prod"}
```

On `update`, the given `varenvs` are merged with the current ones and a `null`
value removes the variable.

### `executor_config_status`

```json
{"request_id": "<id>", "successful": false, "message": "Missing dependencies for nessus in this agent's host"}
```

On success, a new `join_agent` with the updated executors follows.
