# `keyring-core::gate` — Two-Tier Permission Gate & Approval Challenge

## Domain Scope & Admission Boundary

Owns the deterministic write-protection gate (`ADR 0001` Section 4, Track 1D):
- `PermissionPolicy::Standard`: passes `annotations.readOnlyHint == true`; requires `bypassPermissions == true` or a valid deterministic `approvalToken` for all other tools (including unannotated tools), otherwise emits `ApprovalChallenge`.
- `PermissionPolicy::ReadOnly`: hard safety lock rejecting all non-read-only calls even when `bypassPermissions == true`.

### Explicitly Excluded

- **No UI prompts or network I/O.**

## Upstream / Downstream Map

- **Upstream callers:** `gateway`.
- **Downstream callees:** `protocol::{PermissionPolicy, CallerContext, ToolDescriptor, ApprovalChallenge}`, `sha2`.
