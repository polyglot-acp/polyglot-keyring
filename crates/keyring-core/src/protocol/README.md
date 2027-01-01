# `keyring-core::protocol` — Wire Protocol & Domain Types SoT

## Domain Scope & Admission Boundary

This module is the compiler-enforced (`#![deny(missing_docs)]`) Single Source of Truth for:
- Two-plane RPC envelopes (`Control Plane` vs `Data Plane`) matching `spec/keyring-protocol-v1.schema.json`.
- Connector metadata, authorization modes (`oauth21`, `api_key`), two-tier permission policies (`standard`, `read_only`), and self-describing `SecretEnvelope` headers.
- `PLG-8` external tool search/call request and response contracts (`CallerContext`, `ToolSummary`, `ApprovalChallenge`, `CallToolOutcome`).

### Explicitly Excluded from `protocol/`

- **No network I/O, cryptographic operations, or filesystem access.**
- **No plaintext secret fields on wire-serialized response structs** (secrets only enter via write-only Control Plane inputs such as `SetApiKeyRequest` and are never echoed back).

## Upstream / Downstream Map

- **Upstream callers:** All `keyring-core` submodules, `keyring-daemon`, `keyring-ffi`, and `spec/` golden conformance tests.
- **Downstream callees:** `serde`, `serde_json`, `chrono`, and `crate::error::ErrorCode`.
