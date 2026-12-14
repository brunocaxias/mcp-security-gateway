# Product requirements

- **FR-001** The operator chooses allow, approve or block for each registered tool. Unknown tools are blocked. The client discovers allowed and approval-gated tools only.
- **FR-002** Validate arguments against the tool's declared input schema and a 16 KiB size limit. Block catalog changes before dispatch and require operator review. Only operator-selected read-only tools are eligible.
- **FR-003** Show the target and selected non-sensitive arguments in a separate terminal. Accept one decision per request. Refusal, expiration, policy changes and cancellation prevent pending calls from dispatching.
- **FR-004** Maintain durable, correlated events for policy decisions, approvals and outcomes. Require a durable dispatch event before invoking a tool. Record interrupted dispatches as indeterminate and leave retry to the operator.
- **NFR-001** Operate locally as a single-user program with owner-only state.
- **NFR-002** Exclude credentials, raw arguments and outputs from the audit.
- **NFR-003** Bound approval and execution to 60 and 15 seconds respectively. Return at most 256 KiB of accepted result content.

Acceptance covers allowed, invalid, unknown, refused, approved and expired requests, concurrent approvals, audit failure, and recovery after interrupted execution.
