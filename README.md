# MCP Security Gateway

Local gateway for read-only MCP tools. Codex and Claude clients that run local MCP commands start the gateway over stdio, and the gateway starts a trusted MCP server. Use a separate terminal to review approvals and inspect the local SQLite audit.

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

## Configure Codex or Claude

After building the gateway and preparing a policy, print a configuration block for your client. The command prints to stdout and leaves existing client settings intact.

```sh
/path/to/gateway config codex /path/to/state-codex /path/to/policy.json
/path/to/gateway config claude-code /path/to/state-claude-code /path/to/policy.json
/path/to/gateway config claude-desktop /path/to/state-claude-desktop /path/to/policy.json
```

| Local client | Where to put the generated entry |
| --- | --- |
| Codex CLI and Codex IDE extension | Add the TOML section to your Codex `config.toml`. |
| Codex desktop app | In a local workspace, use the MCP settings to add the printed command and arguments, or open the Codex configuration from Settings and add the TOML section. |
| Claude Code CLI, VS Code and JetBrains | Merge the generated entry into the project's `.mcp.json`. Keep machine-specific absolute paths out of shared commits. Verify the connection from Claude Code's MCP menu. |
| Claude Desktop local chat on macOS | Merge the generated entry into `~/Library/Application Support/Claude/claude_desktop_config.json`, then quit and reopen Claude Desktop. |

When merging JSON, add the `security_gateway` key inside the existing `mcpServers` object. In every client, use the gateway entry as the route to the target MCP server and check for a separate direct entry that would bypass it. Desktop and IDE sessions still use the gateway commands in a terminal for approvals. Leave the client's own approval settings at their normal values. For the same policy across clients, use the same policy file and give each simultaneous gateway process its own state directory. Approval IDs and audit events belong to that directory.

The gateway's local targets are Linux and macOS. Native Windows execution and browser or cloud sessions are outside these configurations. Both the client and the upstream use local processes. The configured upstream command must be installed in that execution environment and use an absolute path. GUI clients can start with a different working directory from your terminal. Use absolute upstream file arguments or set the policy’s optional `directory` to an absolute path. If an upstream needs variables supplied by the host, list their names in the policy’s optional `env_from_host` array, such as `["LIBRARY_API_TOKEN"]`. Configure the values in the client’s MCP environment or launch environment. The gateway forwards only explicitly selected host variables to the upstream, in addition to its default PATH and LANG.

References: [Codex MCP configuration](https://learn.chatgpt.com/docs/extend/mcp?surface=app), [Claude Code MCP configuration](https://code.claude.com/docs/en/mcp), [Claude Code settings across local clients](https://code.claude.com/docs/en/settings), [Claude Desktop local setup](https://py.sdk.modelcontextprotocol.io/get-started/real-host/).

## Trust and privacy

The operator chooses trusted upstream executables and explicitly selects known read-only tools. The gateway enforces its own mediated tool path. A host integrating it must prevent the agent from modifying the executable, policy or database, reaching the upstream directly, or invoking the approval commands. Filesystem permissions alone do not isolate processes that share an OS user and unrestricted filesystem access.

The operator can select non-sensitive scalar fields for each approval preview. All other argument values are omitted. Preview data is held in the restricted database while pending and removed from the logical request record on resolution. SQLite storage and backups should be treated as private. The audit has timestamps, identifiers, decisions and outcomes. Credentials and MCP response bodies are excluded. Treat tool output as untrusted data. The pilot accepts text and structured results and rejects other content types or responses above its size limit.

Run `go test ./...` and `go vet ./...` to verify the core and end-to-end flows.

See the [project brief](docs/00-project-brief.md) and [implementation plan](docs/03-implementation-plan.md).
