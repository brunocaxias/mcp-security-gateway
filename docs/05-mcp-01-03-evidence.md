# MCP-01–03 implementation evidence

Date: 2026-12-14

## Scope and result

Reviewed MCP-01, MCP-02 and MCP-03 are implemented only in MCP Security Gateway. No host accounts, group memberships, live client settings, permissions outside disposable test state, or running clients were changed. No commits or external service/configuration writes were made.

## MCP-01 — local isolation and transport

- `mode: "hardened"` binds a non-root `service_uid`, distinct `operator_uid`, distinct agent/operator GIDs, and two absolute Unix socket paths. Invalid or incomplete combinations fail policy loading.
- `daemon STATE POLICY` refuses pilot policies; `serve STATE POLICY` refuses hardened policies. Hardened startup verifies the effective service UID, required groups, a pre-provisioned service-owned `0700` state directory, service-owned setgid `2710` socket directories, and trusted policy/upstream files, optional working directory, and path components.
- The persistent daemon alone owns SQLite and starts the configured upstream. Its agent socket carries MCP only. `connect SOCKET` is the client-launched stdio adapter and has no operator operations.
- The independent operator socket accepts only `pending`, `audit`, `pins`, `approve`, `deny`, and `confirm-tool`. Filesystem group permissions provide the authorization boundary; the documented deployment requires the client identity not belong to the operator group.
- Both sockets are created `0660`, with group inherited from their non-writable setgid directories. An exclusive state lock prevents a second serving process. Unexpected existing socket objects are never replaced.
- Pilot mode remains the default when `mode` is omitted and retains `serve` plus direct state commands for local compatibility.
- Operator provisioning and service-manager hardening guidance is in `README.md`; the strict configuration shape is demonstrated in `hardened-policy.example.json`. These are instructions only and were not applied to the host.

## MCP-02 — exact tool-definition confirmation

- Eligible initial definitions are recorded in `tool_candidates` by server/tool with their full lowercase SHA-256 digest, but are omitted from discovery until confirmed.
- `confirm-tool` compares the supplied 64-character digest byte-for-byte with the currently observed candidate inside a transaction. It cannot accept an abbreviation, a prior digest, or an unobserved tool.
- A changed definition updates the candidate but does not overwrite the last confirmed pin. The tool remains hidden until the new exact digest is confirmed and the gateway restarts.
- The former `review` behavior is retired and returns migration guidance rather than deleting trust state.
- Schema migration adds `confirmed INTEGER NOT NULL DEFAULT 0` to old `tool_pins`. Consequently every pin created automatically by the previous implementation becomes inactive until explicitly reconfirmed after a fresh observation.

## MCP-03 — filtering, state, approval boundary, configuration

- Successful upstream output is copied into a new result with text and structured JSON. Result and text-content metadata are discarded. Resource links, every non-text MCP content type, nil results, and encoded responses over 256 KiB are blocked and audited as `output_blocked`.
- SQLite is forced to mode `0600`; state remains owner-only `0700`. Recovery and conditional approval transitions are unchanged, and the exclusive lock is shared by pilot and daemon serving paths.
- Operator requests are size-bounded, strictly decoded and action-allowlisted. Agent tool calls cannot enter this protocol. Hardened clients receive only `connect SOCKET`; Codex TOML and Claude JSON retain stdio semantics.

## Verification evidence

Final local checks:

```text
env GOCACHE=/tmp/mcp-security-gateway-gocache go test ./... -timeout 60s
ok github.com/brunocaxias/mcp-security-gateway 0.336s

env GOCACHE=/tmp/mcp-security-gateway-gocache go vet ./...
(no findings)

env GOCACHE=/tmp/mcp-security-gateway-gocache go test -race ./... -timeout 90s
ok github.com/brunocaxias/mcp-security-gateway 7.480s

git diff --check
(no findings)
```

Focused ordinary tests cover:

- initial/changed exact pins and migration of legacy auto-pins;
- text sanitization, structured JSON compatibility, and resource-link and oversized-output rejection;
- state/database modes, socket-directory/socket modes and exclusive locking;
- rejection of agent actions on the operator protocol and a valid operator approval transition;
- hardened/pilot client config output, Claude stdio declaration and byte-for-byte stdio-to-Unix-socket relay;
- full pilot discovery, exact confirmation, allow/block/invalid decisions, concurrent single-winner approval, policy-change blocking, recovery and audit failure.

## Real-client check and limitation

Codex CLI `0.177.4` was present; Claude was not present. Codex was run with `--ephemeral --ignore-user-config --ignore-rules`, command-line-only MCP settings, a disposable `/tmp` workspace/state, and the synthetic local demo target. It correctly discovered zero tools before confirmation. `pins` then showed two inactive candidates; exact confirmation changed both to active. On the subsequent harmless `lookup(topic="gardens")` attempt, Codex recognized and started `security_gateway/lookup` but its own noninteractive approval policy stopped the call before it reached the gateway. `default_tools_approval_mode="auto"` did not alter that behavior in this installed client version. A further attempt requiring unsandboxed automatic approval was rejected as too broad and was not bypassed.

Therefore real Codex configuration/discovery and the pre-confirmation boundary were verified, but a completed real-client tool response is genuinely limited by the installed client's independent approval behavior. The same harmless call completes through the official MCP Go client in `TestPilot`. No live Codex configuration or external MCP target was used.
