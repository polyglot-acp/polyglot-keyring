# `keyring-core::oauth` — Standard OAuth 2.1, Loopback Callback & Single-Flight Refresh

## Domain Scope & Admission Boundary

Owns vendor-neutral standard OAuth 2.1 flows (Track 1C):
- RFC 9728 Protected Resource Metadata discovery from `401 WWW-Authenticate` and `.well-known` paths.
- RFC 8414 Authorization Server Metadata discovery (with OIDC Discovery fallback).
- RFC 7591 Dynamic Client Registration (public client `token_endpoint_auth_method: "none"`) and static client fallback.
- PKCE `S256`, CSRF `state`, RFC 9207 `iss` validation, RFC 8707 `resource` binding.
- Ephemeral `127.0.0.1:0/callback` one-shot listener + explicit `CompleteOAuthCallback` mobile fallback.
- RFC 7009 true revocation against dynamically discovered `revocation_endpoint`.
- Per-connector on-demand single-flight token refresh (strictly zero background polling) handling rotating refresh tokens atomically.

### Explicitly Excluded

- **No vendor-specific URLs, scopes, or branching logic.**
- **No background polling timers.**
- **No OS browser launching** (returns `authorize_url` to host/CLI).

## Upstream / Downstream Map

- **Upstream callers:** `gateway`, `oauth` unit/integration tests.
- **Downstream callees:** `reqwest`, `sha2`, `rand`, `tokio::net::TcpListener`, `config::KeyringConfig`.
