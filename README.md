# MCP Security Gateway

Local Linux gateway for read-only MCP tools. The Codex CLI starts the gateway over stdio, and the gateway starts a trusted MCP server. Use a separate terminal to review approvals and inspect the local SQLite audit.

## Run the pilot

Build with Go 1.26.5. Store the executable, policy and state in a directory controlled by the operator and outside agent-writable workspaces.

```sh
pilot="$(mktemp -d)"
go build -o "$pilot/gateway" .
sed "s|/absolute/path/to/gateway|$pilot/gateway|" demo-policy.json > "$pilot/policy.json"
codex -c "mcp_servers.security_gateway.command='$pilot/gateway'" \
  -c "mcp_servers.security_gateway.args=['serve','$pilot/state','$pilot/policy.json']" \
  -c 'mcp_servers.security_gateway.tool_timeout_sec=90' \
  -c 'mcp_servers.security_gateway.default_tools_approval_mode="auto"'
```

Ask Codex to call `lookup` with topic `gardens`, then `read_private` with the same topic. While the second call waits, open another terminal and substitute your actual pilot directory and request ID below.

```sh
/path/to/pilot/gateway pending /path/to/pilot/state
/path/to/pilot/gateway deny /path/to/pilot/state 2
/path/to/pilot/gateway audit /path/to/pilot/state
```

Use `approve` in place of `deny` to allow a single pending request. Pending requests expire after 60 seconds. Restart the Codex session after policy changes. If a tool definition changes, stop the gateway, review the upstream definition, then run `gateway review STATE SERVER TOOL` to allow the next launch to pin the revised definition. Only one serving process can use a state directory at a time.

## Trust and privacy

The operator chooses trusted upstream executables and explicitly selects known read-only tools. The gateway enforces its own mediated tool path. A host integrating it must prevent the agent from modifying the executable, policy or database, reaching the upstream directly, or invoking the approval commands. Filesystem permissions alone do not isolate processes that share an OS user and unrestricted filesystem access.

The operator can select non-sensitive scalar fields for each approval preview. All other argument values are omitted. Preview data is held in the restricted database while pending and removed from the logical request record on resolution. SQLite storage and backups should be treated as private. The audit has timestamps, identifiers, decisions and outcomes. Credentials and MCP response bodies are excluded. Treat tool output as untrusted data. The pilot accepts text and structured results and rejects other content types or responses above its size limit.

Run `go test ./...` and `go vet ./...` to verify the core and end-to-end flows.

See the [project brief](docs/00-project-brief.md) and [implementation plan](docs/03-implementation-plan.md).
