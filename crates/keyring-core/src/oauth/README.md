# `keyring-core::oauth` — Standard OAuth 2.1, Loopback Callback & Single-Flight Refresh

## Domain Scope & Admission Boundary

Owns vendor-neutral standard OAuth 2.1 flows (Track 1C):
- RFC 9728 Protected Resource Metadata discovery from `401 WWW-Authenticate` and `.well-known` paths (with §3.3 resource binding).
- RFC 8414 Authorization Server Metadata discovery (with OIDC Discovery fallback and mandatory PKCE `S256` enforcement).
- RFC 7591 Dynamic Client Registration (public client `token_endpoint_auth_method: "none"`) and static client fallback.
- PKCE `S256`, CSRF `state`, RFC 9207 `iss` validation, RFC 8707 `resource` binding.
- Ephemeral `127.0.0.1:0/callback` one-shot listener (concurrent preconnect-safe handling) + explicit `submit_manual_callback` / `ManualCallbackSubmitter` mobile fallback.
- RFC 7009 true revocation against dynamically discovered `revocation_endpoint`.
- Per-connector on-demand cancellation-safe single-flight token refresh (strictly zero background polling) handling rotating refresh tokens atomically.

### Explicitly Excluded

- **No vendor-specific URLs, scopes, or branching logic.**
- **No background polling timers.**
- **No OS browser launching** (returns `authorize_url` to host/CLI).

## File Index

- `mod.rs`: Public re-exports, hardened no-redirect OAuth HTTP client builder (`build_oauth_http_client`), HTTPS/loopback URL enforcement (`validate_oauth_endpoint_url`), bounded response body reader, constant-time byte comparison, RFC 6749 §2.3.1 `client_secret_basic` header encoding, and secret-safe OAuth error code sanitization.
- `pkce.rs`: RFC 7636 PKCE `S256` generator (`PkceChallenge`) with zeroized `verifier` and 256-bit `OsRng` CSRF `state` generator (`generate_oauth_state`).
- `discovery.rs`: RFC 9728 `WWW-Authenticate` parser (`parse_www_authenticate_resource_metadata`), `ProtectedResourceMetadata` (with §3.3 origin/path binding), RFC 8414 `AuthorizationServerMetadata` (with mandatory `S256` PKCE check), and `discover_oauth_metadata` (with path-aware well-known probing and OIDC fallback).
- `client.rs`: RFC 7591 `register_dynamic_client` (with `static_client_id` bypass), `build_authorization_url` (with RFC 8707 `resource`), `exchange_authorization_code` (`AuthorizationCodeExchangeParams`, CSRF `state` + RFC 9207 `iss` mix-up protection + `client_secret_basic`), and `exchange_refresh_token` (`RefreshTokenExchangeParams`, `invalid_grant` -> `AuthRequired` mapping, `client_secret_basic`, preserving non-rotated refresh tokens).
- `callback.rs`: One-shot `127.0.0.1:0/callback` listener (`LoopbackCallbackHandle`) with bounded concurrent `JoinSet` connection handling, mismatched-`state` noise resilience (returns 400 and keeps listening), immediate `watch`-signaled closure on matching completion/timeout/drop, and `ManualCallbackSubmitter` / `submit_manual_callback` mobile fallback.
- `refresh.rs`: Per-connector on-demand cancellation-safe `SingleFlightRefresher` (`RefreshContext`) coordinating concurrent expiry and `401` refreshes without cross-connector contention, rotated-token loss on caller cancellation, stale-token return when `Unauthorized` joins a non-refreshing `ExpiringSoon` flight, or short-TTL refresh storms.
- `revoke.rs`: RFC 7009 `revoke_remote_tokens_with_params` (revoking `refresh_token` then `access_token`, supporting `client_secret_basic` and `client_secret_post`) with fail-honest non-secret diagnostics when offline or unsupported.

## Upstream / Downstream Map

- **Upstream callers:** `gateway`, `oauth` unit/integration tests.
- **Downstream callees:** `reqwest`, `sha2`, `rand`, `base64`, `url`, `zeroize`, `tokio::net::TcpListener`, `config::KeyringConfig`.
