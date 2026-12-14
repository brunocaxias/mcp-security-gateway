# Implementation plan

- [x] **TASK-001** Create local Go/SQLite gateway, CLI and synthetic upstream.
- [x] **TASK-002** Enforce tool discovery, argument validation, policy decisions and dispatch checks.
- [x] **TASK-003** Implement approvals, a durable audit, and interrupted-call recovery.
- [x] **TASK-004** Document the Mímir controller boundary and subsequent contract work.
- [x] **MCP-01** Add fail-closed service-account isolation with separate agent and operator Unix sockets while preserving pilot stdio.
- [x] **MCP-02** Require exact operator confirmation for initial and changed definition digests; migrate legacy automatic pins as unconfirmed.
- [x] **MCP-03** Harden output, state permissions, locking and the operator approval boundary; add focused tests and deployment guidance.

Validate the protocol with an actual stdio session and use the README to run the interactive Codex pilot.

## Plane tracking

Plan approved for implementation. Local docs are in `docs/`. Plane linking is pending. The local endpoint was inaccessible from the sandbox, and there is no configured connector or local token file.

| Plan task | Plane item |
| --- | --- |
| TASK-001 | Pending |
| TASK-002 | Pending |
| TASK-003 | Pending |
| TASK-004 | Pending |
