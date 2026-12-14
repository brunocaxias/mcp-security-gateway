# MCP Security Gateway

Local gateway for selected read-only MCP tools. Hardened mode runs the gateway and upstream under a dedicated service account, exposes an agent-only MCP socket through a stdio connector, and exposes approvals through a separate operator-only socket. Pilot mode retains the original single-user stdio workflow.

## Run the compatible local pilot

Build with Go 1.26.5. Store the executable, policy, and state outside agent-writable workspaces.

```sh
pilot="$(mktemp -d)"
chmod 700 "$pilot"
go build -o "$pilot/gateway" .
sed "s|/absolute/path/to/gateway|$pilot/gateway|" demo-policy.json > "$pilot/policy.json"
codex -c "mcp_servers.security_gateway.command='$pilot/gateway'" \
  -c "mcp_servers.security_gateway.args=['serve','$pilot/state','$pilot/policy.json']" \
  -c 'mcp_servers.security_gateway.tool_timeout_sec=90'
```

On the first launch, eligible tools are hidden and their definitions are recorded as candidates. In another terminal, copy each complete `observed_digest` from `pins` into `confirm-tool`; do not abbreviate it. Restart the client after confirmation.

```sh
/path/to/pilot/gateway pins /path/to/pilot/state
/path/to/pilot/gateway confirm-tool /path/to/pilot/state demo-library lookup EXACT_64_CHARACTER_DIGEST
```

Changed definitions are hidden in the same way while the last confirmed digest remains recorded. The retired `review` command cannot clear or authorize a pin. Existing databases are migrated safely: pins auto-created by older releases become unconfirmed and require exact-digest confirmation.

Ask the client to call `lookup`, then `read_private`. While the latter waits, use `pending` and approve or deny its request ID. Requests expire after 60 seconds.

```sh
/path/to/pilot/gateway pending /path/to/pilot/state
/path/to/pilot/gateway deny /path/to/pilot/state 2
/path/to/pilot/gateway audit /path/to/pilot/state
```

## Deploy hardened local isolation

Hardened mode requires three identities. The client runs as an agent OS identity that is in the agent transport group but not the operator group. The gateway runs as a non-root service account in both socket groups. The human operator identity owns the policy and is in the operator group but does not run the client. Do not add the client identity to the operator group; doing so removes the approval boundary.

The commands below are an operator checklist, not an installer. Adjust names and numeric IDs for the host. The gateway never creates accounts, changes memberships, edits client settings, or modifies these permissions.

```sh
# Provision with the host's account-management tooling:
# service account: mcp-gateway (non-login, non-root)
# client account/group: mcp-agent (transport only)
# operator group: mcp-operators (approval only)
# add mcp-gateway to mcp-agent and mcp-operators

sudo install -d -o mcp-gateway -g mcp-gateway -m 0700 /var/lib/mcp-security-gateway
sudo install -d -o root -g root -m 0755 /run/mcp-security-gateway
sudo install -d -o mcp-gateway -g mcp-agent -m 2710 /run/mcp-security-gateway/agent
sudo install -d -o mcp-gateway -g mcp-operators -m 2710 /run/mcp-security-gateway/operator
sudo install -d -o root -g root -m 0755 /etc/mcp-security-gateway
sudo install -o OPERATOR -g mcp-gateway -m 0640 hardened-policy.example.json /etc/mcp-security-gateway/policy.json
sudo install -o root -g root -m 0755 gateway /usr/local/libexec/mcp-security-gateway/gateway
```

Replace the example UID/GIDs with `id -u mcp-gateway`, the operator's UID, and the two group IDs. The state directory must already be service-owned mode `0700`; each socket directory must be service-owned, setgid, mode `2710`, and have its configured group. Policy, upstream executable and configured working-directory paths, including parent directories, must be root/operator-owned and not group/world writable. Use a directly installed upstream binary; do not point a trusted interpreter or package runner at agent-writable code or configuration. Hardened startup fails closed on any mismatch and refuses direct stdio `serve`.

Run this under the service manager as `mcp-gateway`, with supplementary `mcp-agent` and `mcp-operators` groups:

```sh
/usr/local/libexec/mcp-security-gateway/gateway daemon \
  /var/lib/mcp-security-gateway /etc/mcp-security-gateway/policy.json
```

Use service-manager hardening appropriate to the upstream: no new privileges, empty capability set, private devices, protected kernel controls and a read-only system, with writes limited to the state and two runtime directories. Restrict network address families only when the selected upstream does not need network access. Re-create the two `/run` directories at boot with the exact ownership and modes above.

The first daemon start observes candidates but exposes no unconfirmed tools. From the operator identity, inspect and confirm each exact digest, then restart the daemon:

```sh
gateway operator /run/mcp-security-gateway/operator/gateway.sock pins
gateway operator /run/mcp-security-gateway/operator/gateway.sock confirm-tool demo-library lookup EXACT_64_CHARACTER_DIGEST
gateway operator /run/mcp-security-gateway/operator/gateway.sock pending
gateway operator /run/mcp-security-gateway/operator/gateway.sock approve 2
gateway operator /run/mcp-security-gateway/operator/gateway.sock audit
```

## Configure local clients

The config command prints a block and never edits host settings. For a hardened policy it emits a stdio `connect` command for the agent socket; for a pilot policy it emits `serve`.

```sh
gateway config codex /var/lib/mcp-security-gateway /etc/mcp-security-gateway/policy.json
gateway config claude-code /var/lib/mcp-security-gateway /etc/mcp-security-gateway/policy.json
gateway config claude-desktop /var/lib/mcp-security-gateway /etc/mcp-security-gateway/policy.json
```

Merge the printed `security_gateway` entry into the client's MCP configuration and remove any direct route to the upstream. Codex receives TOML; Claude Code and Desktop receive JSON, with Claude Code explicitly using `type: stdio`. Generate hardened configuration as the operator, then install only the resulting connector entry for the client identity; the client does not need policy or state access.

The local targets are Linux and macOS. Native Windows and browser/cloud sessions are outside scope. Upstream commands and working directories must be absolute. Only names listed in `env_from_host` are forwarded, in addition to a fixed `PATH` and `LANG`.

## Trust, output, and verification

The operator selects trusted read-only upstreams and tools. Unknown tools, changed/unconfirmed definitions, policy changes, audit failures, invalid input, expired approvals, non-text MCP content, resource links, and responses over 256 KiB are blocked. Text and structured JSON results are returned within the size limit, with protocol metadata removed. Credentials, raw arguments, previews after resolution, and response bodies are excluded from audit records.

Filesystem permissions provide isolation only when agent and operator processes use distinct OS identities. The gateway cannot mediate bypass routes, a compromised privileged operator, or a client identity granted operator access.

Run `go test ./...` and `go vet ./...`. See [technical specification](docs/02-technical-spec.md), [implementation plan](docs/03-implementation-plan.md), and [MCP-01–03 evidence](docs/05-mcp-01-03-evidence.md).
