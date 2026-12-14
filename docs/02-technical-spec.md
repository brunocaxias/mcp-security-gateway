# Technical specification

## Confirmed stack

Go and the official MCP Go SDK implement a standalone Linux and macOS binary. SQLite stores local approval state and audit events. Local Codex and Claude surfaces use stdio to launch the gateway, which uses stdio to launch the operator's configured upstream. The config command prints Codex TOML, Claude Code project JSON or Claude Desktop JSON, with absolute launch paths and no writes to host configuration. Concurrent client processes use separate state directories. The CLI offers serve, pending, approve, deny and audit commands. The demo command runs the sample upstream.

## Policy and state

JSON configuration defines a named upstream executable and per-tool decisions. Tool discovery opens a reviewed catalog for the session. Each call validates its arguments against the underlying tool schema. The gateway compares the current policy and upstream tool definition against the session before dispatch. Restart after reviewing and updating policy or tools.

SQLite transactions implicitly bundle each request state transition with an audit event through triggers. State transitions are conditional updates. The serving process holds an exclusive file lock per state directory. On recovery it expires unfinished approvals and marks interrupted dispatches indeterminate. The audit records the policy digest, session, request ID, tool, decision and time.

## Trust boundary

Use trusted read-only upstreams. Tool metadata carries no permission authority. Keep administrative commands and gateway state outside the agent's writable or executable scope. The gateway does not mediate separate tool routes or enforce host isolation.

## Mímir integration

Run the gateway on the controller side as an MCP process. The controller intersects its session or task permissions with the gateway policy, maintains worker network isolation and treats output as untrusted. The gateway exposes its session and request identifiers through the audit. Before integrating, define how the controller will correlate those identifiers with its own task IDs through an authenticated controller-side interface. The pilot and Mímir remain independent.
