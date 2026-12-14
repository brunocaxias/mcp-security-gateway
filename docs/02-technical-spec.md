# Technical specification

## Confirmed stack

Go and the official MCP Go SDK implement a standalone Linux and macOS binary. SQLite stores local approval state and audit events. Pilot clients launch `serve` over stdio. Hardened clients launch the unprivileged `connect` stdio adapter, which relays MCP to an agent-group Unix socket owned by a persistent gateway service account. A second operator-group socket carries a closed control protocol for pending, audit, pin confirmation, approve and deny operations. The config command prints Codex TOML, Claude Code project JSON or Claude Desktop JSON and never writes host configuration. The demo command runs the sample upstream.

## Policy and state

JSON configuration defines a named upstream executable, per-tool decisions and either `pilot` or `hardened` mode. Hardened configuration binds exact service/operator UIDs, distinct agent/operator GIDs and absolute socket paths. Startup verifies the service identity, supplementary groups, state and socket directory ownership/modes, and trusted ownership and non-writability of the policy, upstream executable, optional working directory and their path components. Hardened configuration fails closed and cannot be used with direct stdio `serve`. The hardened upstream is a directly installed binary, not a trusted interpreter pointed at agent-writable code.

Every eligible initial or changed tool definition is stored as an observed SHA-256 candidate and omitted from discovery until an operator confirms the exact full digest. A confirmed digest activates only an exact match. Legacy auto-created pins migrate with `confirmed=0`, so upgrade cannot silently retain unreviewed trust. Each call validates arguments against the confirmed tool schema and compares the current policy and upstream catalog again before dispatch.

SQLite transactions implicitly bundle each request state transition with an audit event through triggers. State transitions are conditional updates. The serving process holds an exclusive file lock per state directory. On recovery it expires unfinished approvals and marks interrupted dispatches indeterminate. The audit records the policy digest, session, request ID, tool, decision and time. Database files are mode `0600`; state is service-owned mode `0700` in hardened mode.

## Trust boundary

Use trusted read-only upstreams. Tool metadata carries no permission authority. Hardened deployment uses separate agent, gateway service and operator OS identities. The client identity has only transport-group access; the operator identity has only control-group access; the service account owns state and launches the upstream. Socket directories are service-owned setgid mode `2710`, and sockets are mode `0660`. The client must not be a member of the operator group. Pilot mode intentionally retains its single-user compatibility boundary.

Text and structured JSON results cross back to the client within a shared 256 KiB response limit. Resource links and non-text MCP content are rejected. Result and text-content metadata are removed. The gateway does not mediate separate direct routes to the upstream, so deployment must remove such bypasses.

## Mímir integration

Run the gateway on the controller side as an MCP process. The controller intersects its session or task permissions with the gateway policy, maintains worker network isolation and treats output as untrusted. The gateway exposes its session and request identifiers through the audit. Before integrating, define how the controller will correlate those identifiers with its own task IDs through an authenticated controller-side interface. The pilot and Mímir remain independent.
