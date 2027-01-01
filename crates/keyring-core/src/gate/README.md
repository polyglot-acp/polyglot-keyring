# `keyring-core::gate` — Two-Tier Permission Gate & Approval Challenge

## Domain Scope & Admission Boundary

Owns the deterministic write-protection gate (`ADR 0001` Section 4, Track 1D):
- `PermissionPolicy::Standard`: passes `annotations.readOnlyHint == true`; requires `bypassPermissions == true` or a valid HMAC-SHA256 `approvalToken` bound to `(session_id, connector_id, tool_name, canonical_arguments)` for all other tools (including unannotated tools), otherwise emits `ApprovalChallenge`.
- `PermissionPolicy::ReadOnly`: hard safety lock rejecting all non-read-only calls even when `bypassPermissions == true` or an approval token is supplied.

### Explicitly Excluded

- **No UI prompts or network I/O.**

## File Index

- `mod.rs`: `GateOutcome`, canonical JSON SHA-256 `compute_approval_binding_digest`, constant-time HMAC-SHA256 `ApprovalTokenSigner`, and `evaluate_tool_call`.

## Upstream / Downstream Map

- **Upstream callers:** `gateway`, `mcp_gate_tests`.
- **Downstream callees:** `protocol::{PermissionPolicy, CallerContext, ToolDescriptor, ApprovalChallenge}`, `sha2`, `rand`, `base64`, `zeroize`.
