# Decision log

## 2026-12-14 — Standalone local pilot

The operator confirmed a standalone project, local single-user operation, read-only tools, terminal approvals, Go and SQLite, and Codex as the first client. Go aligns with Mímir and avoids introducing the separate runtime considered with TypeScript. A local binary and stdio keep the first release free of hosted services. The future Mímir integration stays behind its controller boundary and remains a separate milestone.

Approval and execution deadlines, size limits, operator-managed trusted tools and the JSON policy are defaults chosen for the pilot. Evaluate these defaults using the demo and a real read-only workflow.

## Local client compatibility

Use the same stdio gateway for local Codex and Claude sessions. Generate a configuration snippet for each client family and keep application settings edits under operator control. Extend the build to macOS to cover local desktop applications. Concurrent clients use separate state directories and can share a policy. Native Windows and browser-hosted execution require separate support.
