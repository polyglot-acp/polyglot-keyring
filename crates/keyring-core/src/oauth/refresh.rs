//! Per-connector on-demand cancellation-safe single-flight OAuth 2.1 token refresh coordinator.
//!
//! Strictly enforces:
//! - **Zero background polling:** Refresh runs ONLY when an active caller hits an expiring token
//!   or an upstream `401 Unauthorized`.
//! - **Per-connector isolation:** Distinct connectors track independent in-flight refresh slots
//!   and never block each other.
//! - **Cancellation safety & Refresh Token Rotation safety:** The winning refresh executes inside
//!   a cancellation-shielded `tokio::spawn` task so dropping Caller 1 mid-flight never loses a
//!   rotated `refresh_token` or triggers upstream reuse detection. Concurrent waiters share that
//!   single flight's persisted credential directly (coalescing to 1 upstream call even when
//!   `expires_in <= refresh_lead_window`).
//! - **401 non-stale guarantee:** A `RefreshTrigger::Unauthorized` caller that joins a concurrent
//!   `ExpiringSoon` flight which returned the same rejected token without refreshing automatically
//!   re-contends (bounded to at most 2 attempts) for a genuine upstream refresh, and fails closed
//!   with `AuthRequired` if the budget is exhausted or upstream re-issues the same rejected token.
//!
//! - **Upstream callers:** `crate::gateway` and `oauth` concurrency tests.
//! - **Downstream callees:** `tokio::sync::watch`, `chrono`, `zeroize`, `crate::oauth::client`.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use tokio::sync::watch;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::KeyringConfig;
use crate::error::{KeyringError, KeyringResult};
use crate::oauth::client::{exchange_refresh_token, OAuthTokenGrant, RefreshTokenExchangeParams};

/// Hard upper bound on single-flight attempts for `RefreshTrigger::Unauthorized` callers
/// (1 initial join/lead + at most 1 fresh re-attempt if a joined `ExpiringSoon` flight returned
/// the rejected access token without refreshing). Prevents infinite loops if an upstream server
/// repeatedly re-issues the same rejected token.
const MAX_UNAUTHORIZED_FLIGHT_ATTEMPTS: usize = 2;

/// Decrypted OAuth credential snapshot operated on inside the single-flight refresh task.
///
/// Automatically zeroizes all secret fields on drop and redacts them in [`std::fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RefreshableCredential {
    /// Monotonic connector credential epoch bound into AES-GCM AAD.
    #[zeroize(skip)]
    pub credential_epoch: u64,
    /// Current OAuth access token.
    pub access_token: String,
    /// Optional rotating OAuth refresh token.
    pub refresh_token: Option<String>,
    /// Optional UTC expiration timestamp of `access_token`.
    #[zeroize(skip)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Discovered RFC 8414 token endpoint URL.
    #[zeroize(skip)]
    pub token_endpoint: String,
    /// Registered OAuth `client_id`.
    #[zeroize(skip)]
    pub client_id: String,
    /// Optional confidential `client_secret`.
    pub client_secret: Option<String>,
    /// Optional token endpoint auth method (`"client_secret_basic"`, `"client_secret_post"`, or `"none"`).
    #[zeroize(skip)]
    pub token_endpoint_auth_method: Option<String>,
    /// Optional RFC 8707 `resource` indicator.
    #[zeroize(skip)]
    pub resource: Option<String>,
    /// Granted scopes.
    #[zeroize(skip)]
    pub scopes: Vec<String>,
    /// OAuth token type (typically `"Bearer"`).
    #[zeroize(skip)]
    pub token_type: String,
}

impl std::fmt::Debug for RefreshableCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshableCredential")
            .field("credential_epoch", &self.credential_epoch)
            .field("access_token", &"[REDACTED]")
            .field("has_refresh_token", &self.refresh_token.is_some())
            .field("expires_at", &self.expires_at)
            .field("client_id", &self.client_id)
            .field("has_client_secret", &self.client_secret.is_some())
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .field("token_type", &self.token_type)
            .finish()
    }
}

impl RefreshableCredential {
    /// Returns `true` if `expires_at` is present and lies at or before `now + lead_window`.
    pub fn is_expiring(&self, now: DateTime<Utc>, lead_window: Duration) -> bool {
        let Some(expires_at) = self.expires_at else {
            return false;
        };
        let lead = ChronoDuration::from_std(lead_window).unwrap_or_else(|_| ChronoDuration::zero());
        expires_at <= now + lead
    }

    /// Applies an [`OAuthTokenGrant`] returned by the token endpoint, preserving the existing
    /// `refresh_token` if the authorization server did not issue a rotated one.
    pub fn apply_grant(&self, grant: &OAuthTokenGrant) -> Self {
        let next_refresh = grant
            .refresh_token
            .as_ref()
            .filter(|t| !t.is_empty())
            .cloned()
            .or_else(|| self.refresh_token.clone());
        let next_scopes = if grant.scopes.is_empty() {
            self.scopes.clone()
        } else {
            grant.scopes.clone()
        };

        Self {
            credential_epoch: self.credential_epoch,
            access_token: grant.access_token.clone(),
            refresh_token: next_refresh,
            expires_at: grant.expires_at,
            token_endpoint: self.token_endpoint.clone(),
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
            token_endpoint_auth_method: self.token_endpoint_auth_method.clone(),
            resource: self.resource.clone(),
            scopes: next_scopes,
            token_type: grant.token_type.clone(),
        }
    }
}

/// Reason a caller entered [`SingleFlightRefresher::refresh_if_needed`].
#[derive(Clone, PartialEq, Eq)]
pub enum RefreshTrigger {
    /// Proactive on-demand check: refresh only when the persisted token is expiring within
    /// `lead_window`.
    ExpiringSoon,
    /// Reactive `401 Unauthorized` check: refresh only if the persisted token still matches the
    /// rejected token (preventing redundant refreshes when an earlier flight already rotated it).
    Unauthorized {
        /// The exact access token rejected by the upstream server.
        rejected_access_token: Zeroizing<String>,
    },
}

impl std::fmt::Debug for RefreshTrigger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ExpiringSoon => f.write_str("RefreshTrigger::ExpiringSoon"),
            Self::Unauthorized { .. } => f.write_str("RefreshTrigger::Unauthorized([REDACTED])"),
        }
    }
}

/// Request context passed to [`SingleFlightRefresher::refresh_if_needed`] and
/// [`SingleFlightRefresher::refresh_with_http`].
#[derive(Debug, Clone)]
pub struct RefreshContext<'a> {
    /// Target connector identifier (isolates single-flight locks per connector).
    pub connector_id: &'a str,
    /// Expected connector `credential_epoch` (fails closed if credentials changed/revoked).
    pub expected_epoch: u64,
    /// Trigger condition (`ExpiringSoon` or `Unauthorized`).
    pub trigger: RefreshTrigger,
    /// Caller's UTC clock snapshot for deterministic expiry comparison.
    pub now: DateTime<Utc>,
}

/// Result returned by [`SingleFlightRefresher::refresh_if_needed`].
#[derive(Debug, Clone)]
pub struct RefreshOutcome {
    /// Latest valid credential ready for immediate upstream use.
    pub credential: RefreshableCredential,
    /// `true` if this invocation led the upstream refresh; `false` if it coalesced onto a fresh
    /// credential already refreshed by an in-flight peer or found non-expiring in storage.
    pub refreshed: bool,
}

#[derive(Clone)]
enum SharedRefreshError {
    InvalidRequest(String),
    ConnectorNotFound(String),
    VaultUnavailable(String),
    VaultCrypto(String),
    VaultStorage(String),
    AuthRequired {
        connector_id: String,
        reason: String,
    },
    OAuth(String),
    UnsafeEndpoint(String),
    Upstream(String),
    Other(String),
}

impl SharedRefreshError {
    fn from_keyring(err: KeyringError) -> Self {
        match err {
            KeyringError::InvalidRequest(m) => Self::InvalidRequest(m),
            KeyringError::ConnectorNotFound(m) => Self::ConnectorNotFound(m),
            KeyringError::VaultUnavailable(m) => Self::VaultUnavailable(m),
            KeyringError::VaultCrypto(m) => Self::VaultCrypto(m),
            KeyringError::VaultStorage(m) => Self::VaultStorage(m),
            KeyringError::AuthRequired {
                connector_id,
                reason,
            } => Self::AuthRequired {
                connector_id,
                reason,
            },
            KeyringError::OAuth(m) => Self::OAuth(m),
            KeyringError::UnsafeEndpoint(m) => Self::UnsafeEndpoint(m),
            KeyringError::Upstream(m) => Self::Upstream(m),
            other => Self::Other(other.to_string()),
        }
    }

    fn into_keyring(self) -> KeyringError {
        match self {
            Self::InvalidRequest(m) => KeyringError::InvalidRequest(m),
            Self::ConnectorNotFound(m) => KeyringError::ConnectorNotFound(m),
            Self::VaultUnavailable(m) => KeyringError::VaultUnavailable(m),
            Self::VaultCrypto(m) => KeyringError::VaultCrypto(m),
            Self::VaultStorage(m) => KeyringError::VaultStorage(m),
            Self::AuthRequired {
                connector_id,
                reason,
            } => KeyringError::AuthRequired {
                connector_id,
                reason,
            },
            Self::OAuth(m) => KeyringError::OAuth(m),
            Self::UnsafeEndpoint(m) => KeyringError::UnsafeEndpoint(m),
            Self::Upstream(m) => KeyringError::Upstream(m),
            Self::Other(m) => KeyringError::OAuth(m),
        }
    }
}

#[derive(Clone)]
struct FlightOutput {
    credential: RefreshableCredential,
    performed_refresh: bool,
}

type FlightChannelValue = Option<Result<FlightOutput, SharedRefreshError>>;

#[derive(Clone)]
struct InFlightEntry {
    flight_id: u64,
    expected_epoch: u64,
    rx: watch::Receiver<FlightChannelValue>,
}

struct FlightCleanupGuard {
    flights: Arc<StdMutex<HashMap<String, InFlightEntry>>>,
    connector_id: String,
    flight_id: u64,
}

impl Drop for FlightCleanupGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.flights.lock() {
            if map
                .get(&self.connector_id)
                .is_some_and(|entry| entry.flight_id == self.flight_id)
            {
                map.remove(&self.connector_id);
            }
        }
    }
}

/// Per-connector cancellation-safe single-flight token refresh coordinator.
#[derive(Debug, Default)]
pub struct SingleFlightRefresher {
    flights: Arc<StdMutex<HashMap<String, InFlightEntry>>>,
    next_flight_id: AtomicU64,
}

impl std::fmt::Debug for InFlightEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InFlightEntry")
            .field("flight_id", &self.flight_id)
            .field("expected_epoch", &self.expected_epoch)
            .finish()
    }
}

impl SingleFlightRefresher {
    /// Creates a new empty single-flight coordinator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Coordinates an on-demand, cancellation-safe single-flight refresh for `ctx.connector_id`.
    ///
    /// Under concurrent calls targeting the same `(connector_id, expected_epoch)`:
    /// 1. The first caller claims the connector's in-flight slot and spawns a single one-shot
    ///    cancellation-shielded task executing `load_current` -> `perform_refresh` ->
    ///    `persist_updated`.
    /// 2. Dropping the leader's future never cancels the spawned refresh/persist task, preventing
    ///    loss of rotated refresh tokens and token-family compromise.
    /// 3. Concurrent callers join the active flight's `watch` channel and receive the persisted
    ///    credential directly (`refreshed: false`) without issuing duplicate upstream requests—
    ///    even when the upstream AS issues short-lived tokens (`expires_in <= lead_window`).
    /// 4. If a `RefreshTrigger::Unauthorized` caller joins an `ExpiringSoon` flight that returned
    ///    the same rejected token without refreshing, it re-contends once (bounded by
    ///    `MAX_UNAUTHORIZED_FLIGHT_ATTEMPTS = 2`) for a genuine upstream refresh.
    /// 5. Distinct `connector_id` values run completely concurrently without mutual blocking.
    pub async fn refresh_if_needed<LoadFn, LoadFut, RefreshFn, RefreshFut, PersistFn, PersistFut>(
        &self,
        ctx: RefreshContext<'_>,
        lead_window: Duration,
        load_current: LoadFn,
        perform_refresh: RefreshFn,
        persist_updated: PersistFn,
    ) -> KeyringResult<RefreshOutcome>
    where
        LoadFn: Fn() -> LoadFut + Send + Sync + 'static,
        LoadFut: Future<Output = KeyringResult<RefreshableCredential>> + Send + 'static,
        RefreshFn: Fn(RefreshableCredential) -> RefreshFut + Send + Sync + 'static,
        RefreshFut: Future<Output = KeyringResult<OAuthTokenGrant>> + Send + 'static,
        PersistFn: Fn(RefreshableCredential) -> PersistFut + Send + Sync + 'static,
        PersistFut: Future<Output = KeyringResult<()>> + Send + 'static,
    {
        let load_current = Arc::new(load_current);
        let perform_refresh = Arc::new(perform_refresh);
        let persist_updated = Arc::new(persist_updated);

        let max_attempts = match &ctx.trigger {
            RefreshTrigger::ExpiringSoon => 1,
            RefreshTrigger::Unauthorized { .. } => MAX_UNAUTHORIZED_FLIGHT_ATTEMPTS,
        };

        let mut observed_actual_refresh = false;

        for attempt in 0..max_attempts {
            let (outcome, flight_performed_refresh) = self
                .run_single_attempt(
                    &ctx,
                    lead_window,
                    Arc::clone(&load_current),
                    Arc::clone(&perform_refresh),
                    Arc::clone(&persist_updated),
                )
                .await?;

            if flight_performed_refresh {
                observed_actual_refresh = true;
            }

            let returned_rejected_token = match &ctx.trigger {
                RefreshTrigger::ExpiringSoon => false,
                RefreshTrigger::Unauthorized {
                    rejected_access_token,
                } => outcome.credential.access_token == rejected_access_token.as_str(),
            };

            if !returned_rejected_token {
                return Ok(outcome);
            }

            // Distinguish:
            // - An actual upstream refresh ran yet still yielded the rejected token -> AuthRequired.
            // - Budget exhausted solely by joining concurrent non-refreshing flights (no upstream
            //   refresh ever executed) -> retryable OAuth error so gateway never wipes a valid login.
            if observed_actual_refresh {
                return Err(KeyringError::AuthRequired {
                    connector_id: ctx.connector_id.to_string(),
                    reason: "OAuth refresh executed upstream but still yielded the rejected access token after 401; interactive re-authorization required".to_string(),
                });
            }

            if attempt + 1 >= max_attempts {
                return Err(KeyringError::OAuth(
                    "OAuth 401 refresh contended with concurrent non-refreshing flights and exhausted retry budget without executing an upstream refresh; retry request".to_string(),
                ));
            }
        }

        Err(KeyringError::OAuth(
            "OAuth 401 refresh retry budget exhausted without executing an upstream refresh; retry request".to_string(),
        ))
    }

    async fn run_single_attempt<LoadFn, LoadFut, RefreshFn, RefreshFut, PersistFn, PersistFut>(
        &self,
        ctx: &RefreshContext<'_>,
        lead_window: Duration,
        load_current: Arc<LoadFn>,
        perform_refresh: Arc<RefreshFn>,
        persist_updated: Arc<PersistFn>,
    ) -> KeyringResult<(RefreshOutcome, bool)>
    where
        LoadFn: Fn() -> LoadFut + Send + Sync + 'static,
        LoadFut: Future<Output = KeyringResult<RefreshableCredential>> + Send + 'static,
        RefreshFn: Fn(RefreshableCredential) -> RefreshFut + Send + Sync + 'static,
        RefreshFut: Future<Output = KeyringResult<OAuthTokenGrant>> + Send + 'static,
        PersistFn: Fn(RefreshableCredential) -> PersistFut + Send + Sync + 'static,
        PersistFut: Future<Output = KeyringResult<()>> + Send + 'static,
    {
        // If a prior flight for a *different* epoch is finishing on this connector, drain once
        // before attempting to claim so epochs do not interleave persistence. If another
        // different-epoch flight immediately claims the slot before we re-acquire, return a
        // retryable `KeyringError::OAuth` (never `AuthRequired`) so valid newer logins are never
        // falsely marked `needs_reauth`.
        let existing = {
            let map = self
                .flights
                .lock()
                .expect("single-flight registry mutex poisoned");
            map.get(ctx.connector_id).cloned()
        };
        match existing {
            Some(entry) if entry.expected_epoch == ctx.expected_epoch => {
                return await_flight(entry.rx, false).await;
            }
            Some(entry) => {
                let _ = await_flight(entry.rx, false).await;
            }
            None => {}
        }

        enum FlightClaim {
            Lead(watch::Receiver<FlightChannelValue>),
            Join(watch::Receiver<FlightChannelValue>),
            EpochConflict(watch::Receiver<FlightChannelValue>),
        }

        // Atomically claim the in-flight slot or join a peer that claimed it between checks.
        let claim = {
            let mut map = self
                .flights
                .lock()
                .expect("single-flight registry mutex poisoned");

            if let Some(entry) = map.get(ctx.connector_id) {
                if entry.expected_epoch == ctx.expected_epoch {
                    FlightClaim::Join(entry.rx.clone())
                } else {
                    FlightClaim::EpochConflict(entry.rx.clone())
                }
            } else {
                let flight_id = self.next_flight_id.fetch_add(1, Ordering::Relaxed) + 1;
                let (tx, rx) = watch::channel(None);
                map.insert(
                    ctx.connector_id.to_string(),
                    InFlightEntry {
                        flight_id,
                        expected_epoch: ctx.expected_epoch,
                        rx: rx.clone(),
                    },
                );

                let flights_arc = Arc::clone(&self.flights);
                let req = OwnedRefreshRequest {
                    connector_id: ctx.connector_id.to_string(),
                    expected_epoch: ctx.expected_epoch,
                    trigger: ctx.trigger.clone(),
                    lead_window,
                    now: ctx.now,
                };

                // Cancellation-shielded one-shot task: once claimed, refresh + atomic persist
                // finishes even if the originating caller future is dropped.
                tokio::spawn(async move {
                    let cleanup = FlightCleanupGuard {
                        flights: flights_arc,
                        connector_id: req.connector_id.clone(),
                        flight_id,
                    };

                    let result =
                        execute_single_flight(req, load_current, perform_refresh, persist_updated)
                            .await
                            .map_err(SharedRefreshError::from_keyring);

                    // Remove active slot BEFORE notifying waiters so subsequent callers inspect
                    // the newly persisted state cleanly.
                    drop(cleanup);
                    let _ = tx.send(Some(result));
                });

                FlightClaim::Lead(rx)
            }
        };

        match claim {
            FlightClaim::Lead(rx) => await_flight(rx, true).await,
            FlightClaim::Join(rx) => await_flight(rx, false).await,
            FlightClaim::EpochConflict(other_rx) => {
                let _ = await_flight(other_rx, false).await;
                Err(KeyringError::OAuth(
                    "concurrent OAuth refresh in flight for a different credential epoch; retry request"
                        .to_string(),
                ))
            }
        }
    }

    /// Convenience wrapper over [`Self::refresh_if_needed`] that executes the standard RFC 6749 /
    /// OAuth 2.1 `grant_type=refresh_token` HTTP exchange against `current.token_endpoint`.
    pub async fn refresh_with_http<LoadFn, LoadFut, PersistFn, PersistFut>(
        &self,
        http: &reqwest::Client,
        config: &KeyringConfig,
        ctx: RefreshContext<'_>,
        load_current: LoadFn,
        persist_updated: PersistFn,
    ) -> KeyringResult<RefreshOutcome>
    where
        LoadFn: Fn() -> LoadFut + Send + Sync + 'static,
        LoadFut: Future<Output = KeyringResult<RefreshableCredential>> + Send + 'static,
        PersistFn: Fn(RefreshableCredential) -> PersistFut + Send + Sync + 'static,
        PersistFut: Future<Output = KeyringResult<()>> + Send + 'static,
    {
        let http_cloned = http.clone();
        let config_cloned = config.clone();
        let lead_window = config.refresh_lead_window;
        let connector_id_owned = ctx.connector_id.to_string();

        self.refresh_if_needed(
            ctx,
            lead_window,
            load_current,
            move |current| {
                let http_inner = http_cloned.clone();
                let config_inner = config_cloned.clone();
                let connector_id_inner = connector_id_owned.clone();
                async move {
                    let refresh_token = current.refresh_token.clone().unwrap_or_default();
                    exchange_refresh_token(
                        &http_inner,
                        &config_inner,
                        &RefreshTokenExchangeParams {
                            connector_id: Some(&connector_id_inner),
                            token_endpoint: &current.token_endpoint,
                            client_id: &current.client_id,
                            client_secret: current.client_secret.as_deref(),
                            token_endpoint_auth_method: current
                                .token_endpoint_auth_method
                                .as_deref(),
                            refresh_token: &refresh_token,
                            resource: current.resource.as_deref(),
                        },
                    )
                    .await
                }
            },
            persist_updated,
        )
        .await
    }
}

async fn await_flight(
    mut rx: watch::Receiver<FlightChannelValue>,
    is_leader: bool,
) -> KeyringResult<(RefreshOutcome, bool)> {
    let completed = rx
        .wait_for(|val| val.is_some())
        .await
        .map_err(|_| {
            KeyringError::OAuth("in-flight OAuth refresh task terminated unexpectedly".to_string())
        })?
        .clone()
        .expect("wait_for guaranteed Some");

    match completed {
        Ok(output) => Ok((
            RefreshOutcome {
                credential: output.credential,
                refreshed: is_leader && output.performed_refresh,
            },
            output.performed_refresh,
        )),
        Err(err) => Err(err.into_keyring()),
    }
}

struct OwnedRefreshRequest {
    connector_id: String,
    expected_epoch: u64,
    trigger: RefreshTrigger,
    lead_window: Duration,
    now: DateTime<Utc>,
}

async fn execute_single_flight<LoadFn, LoadFut, RefreshFn, RefreshFut, PersistFn, PersistFut>(
    req: OwnedRefreshRequest,
    load_current: Arc<LoadFn>,
    perform_refresh: Arc<RefreshFn>,
    persist_updated: Arc<PersistFn>,
) -> KeyringResult<FlightOutput>
where
    LoadFn: Fn() -> LoadFut,
    LoadFut: Future<Output = KeyringResult<RefreshableCredential>>,
    RefreshFn: Fn(RefreshableCredential) -> RefreshFut,
    RefreshFut: Future<Output = KeyringResult<OAuthTokenGrant>>,
    PersistFn: Fn(RefreshableCredential) -> PersistFut,
    PersistFut: Future<Output = KeyringResult<()>>,
{
    let current = load_current().await?;

    if current.credential_epoch != req.expected_epoch {
        return Err(KeyringError::AuthRequired {
            connector_id: req.connector_id,
            reason: "connector credentials changed or were revoked during refresh".to_string(),
        });
    }

    let needs_refresh = match &req.trigger {
        RefreshTrigger::ExpiringSoon => current.is_expiring(req.now, req.lead_window),
        RefreshTrigger::Unauthorized {
            rejected_access_token,
        } => {
            current.access_token == rejected_access_token.as_str()
                || current.is_expiring(req.now, req.lead_window)
        }
    };

    if !needs_refresh {
        return Ok(FlightOutput {
            credential: current,
            performed_refresh: false,
        });
    }

    if current
        .refresh_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none()
    {
        return Err(KeyringError::AuthRequired {
            connector_id: req.connector_id,
            reason: "no refresh token available; interactive re-authorization required".to_string(),
        });
    }

    let grant = perform_refresh(current.clone()).await?;
    let updated = current.apply_grant(&grant);

    persist_updated(updated.clone()).await?;

    Ok(FlightOutput {
        credential: updated,
        performed_refresh: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    fn sample_cred(token: &str) -> RefreshableCredential {
        RefreshableCredential {
            credential_epoch: 1,
            access_token: token.to_string(),
            refresh_token: Some("rt-valid".to_string()),
            expires_at: Some(Utc::now() + ChronoDuration::minutes(30)),
            token_endpoint: "https://auth.example.com/token".to_string(),
            client_id: "client-1".to_string(),
            client_secret: None,
            token_endpoint_auth_method: Some("none".to_string()),
            resource: Some("https://mcp.example.com/mcp".to_string()),
            scopes: vec!["read".to_string()],
            token_type: "Bearer".to_string(),
        }
    }

    #[tokio::test]
    async fn unauthorized_joining_two_non_refreshing_flights_returns_retryable_oauth_error() {
        let refresher = Arc::new(SingleFlightRefresher::new());
        let stale_cred = sample_cred("stale-token-x");

        // Pre-seed two back-to-back non-refreshing flights (simulating two ExpiringSoon leaders
        // that never refresh because the token clock is not expiring).
        let (tx1, rx1) = watch::channel(None);
        let (tx2, rx2) = watch::channel(None);
        {
            let mut map = refresher.flights.lock().expect("flights lock");
            map.insert(
                "conn-1".to_string(),
                InFlightEntry {
                    flight_id: 101,
                    expected_epoch: 1,
                    rx: rx1,
                },
            );
        }

        let refresher_b = Arc::clone(&refresher);
        let b_handle = tokio::spawn(async move {
            refresher_b
                .refresh_if_needed(
                    RefreshContext {
                        connector_id: "conn-1",
                        expected_epoch: 1,
                        trigger: RefreshTrigger::Unauthorized {
                            rejected_access_token: Zeroizing::new("stale-token-x".to_string()),
                        },
                        now: Utc::now(),
                    },
                    Duration::from_secs(60),
                    || async { panic!("B should join pre-seeded flights 1 and 2, never lead") },
                    |_| async { panic!("no upstream refresh should run") },
                    |_| async { Ok(()) },
                )
                .await
        });

        // Wait deterministically until B holds a receiver clone on flight 1 (receiver_count >= 2:
        // one in the map and one cloned by B).
        while tx1.receiver_count() < 2 {
            tokio::task::yield_now().await;
        }

        // Atomically swap flight 1 -> flight 2 BEFORE notifying flight 1 so B's second attempt is
        // 100% guaranteed to join non-refreshing flight 2 with zero race conditions.
        {
            let mut map = refresher.flights.lock().expect("flights lock");
            map.insert(
                "conn-1".to_string(),
                InFlightEntry {
                    flight_id: 102,
                    expected_epoch: 1,
                    rx: rx2,
                },
            );
        }

        tx1.send(Some(Ok(FlightOutput {
            credential: stale_cred.clone(),
            performed_refresh: false,
        })))
        .expect("send flight 1");

        // Wait deterministically until B joins flight 2.
        while tx2.receiver_count() < 2 {
            tokio::task::yield_now().await;
        }

        {
            let mut map = refresher.flights.lock().expect("flights lock");
            map.remove("conn-1");
        }

        tx2.send(Some(Ok(FlightOutput {
            credential: stale_cred,
            performed_refresh: false,
        })))
        .expect("send flight 2");

        let err = b_handle
            .await
            .expect("join b")
            .expect_err("must error when both joined flights returned rejected token");
        assert_eq!(
            err.code(),
            ErrorCode::OAuthError,
            "never-refreshed retry exhaustion MUST return retryable OAuthError, NOT AuthRequired"
        );
    }

    #[tokio::test]
    async fn unauthorized_after_actual_refresh_returning_same_token_returns_auth_required() {
        let refresher = SingleFlightRefresher::new();
        let stale_cred = sample_cred("stuck-token-y");
        let cred_for_load = stale_cred.clone();

        let err = refresher
            .refresh_if_needed(
                RefreshContext {
                    connector_id: "conn-2",
                    expected_epoch: 1,
                    trigger: RefreshTrigger::Unauthorized {
                        rejected_access_token: Zeroizing::new("stuck-token-y".to_string()),
                    },
                    now: Utc::now(),
                },
                Duration::from_secs(60),
                move || {
                    let c = cred_for_load.clone();
                    async move { Ok(c) }
                },
                |_| async {
                    Ok(OAuthTokenGrant {
                        access_token: "stuck-token-y".to_string(),
                        refresh_token: Some("rt-2".to_string()),
                        expires_at: Some(Utc::now() + ChronoDuration::hours(1)),
                        scopes: vec!["read".to_string()],
                        token_type: "Bearer".to_string(),
                    })
                },
                |_| async { Ok(()) },
            )
            .await
            .expect_err("upstream refresh returning identical rejected token must fail");
        assert_eq!(err.code(), ErrorCode::AuthRequired);
    }

    #[tokio::test]
    async fn epoch_conflict_returns_retryable_oauth_error_not_auth_required() {
        let refresher = Arc::new(SingleFlightRefresher::new());
        let old_cred = sample_cred("old-epoch-token");

        // Pre-seed two back-to-back flights belonging to an *older* epoch (epoch 1) while a fresh
        // caller arrives with the newly installed epoch (epoch 2).
        // Flight 1 drains in the initial check; Flight 2 occupies the slot right before `claim`,
        // deterministically hitting `FlightClaim::EpochConflict`.
        let (tx1, rx1) = watch::channel(None);
        let (tx2, rx2) = watch::channel(None);
        {
            let mut map = refresher.flights.lock().expect("flights lock");
            map.insert(
                "conn-epoch-conflict".to_string(),
                InFlightEntry {
                    flight_id: 201,
                    expected_epoch: 1,
                    rx: rx1,
                },
            );
        }

        let refresher_new = Arc::clone(&refresher);
        let new_epoch_handle = tokio::spawn(async move {
            refresher_new
                .refresh_if_needed(
                    RefreshContext {
                        connector_id: "conn-epoch-conflict",
                        expected_epoch: 2,
                        trigger: RefreshTrigger::ExpiringSoon,
                        now: Utc::now(),
                    },
                    Duration::from_secs(60),
                    || async {
                        panic!("epoch conflict caller must not lead while epoch 1 holds slot")
                    },
                    |_| async { panic!("no upstream refresh should execute") },
                    |_| async { Ok(()) },
                )
                .await
        });

        while tx1.receiver_count() < 2 {
            tokio::task::yield_now().await;
        }

        // Swap in a second older-epoch flight BEFORE releasing flight 1 so the caller deterministically
        // hits `FlightClaim::EpochConflict` on claim.
        {
            let mut map = refresher.flights.lock().expect("flights lock");
            map.insert(
                "conn-epoch-conflict".to_string(),
                InFlightEntry {
                    flight_id: 202,
                    expected_epoch: 1,
                    rx: rx2,
                },
            );
        }
        tx1.send(Some(Ok(FlightOutput {
            credential: old_cred.clone(),
            performed_refresh: false,
        })))
        .expect("release flight 1");

        while tx2.receiver_count() < 2 {
            tokio::task::yield_now().await;
        }
        {
            let mut map = refresher.flights.lock().expect("flights lock");
            map.remove("conn-epoch-conflict");
        }
        tx2.send(Some(Ok(FlightOutput {
            credential: old_cred,
            performed_refresh: false,
        })))
        .expect("release flight 2");

        let err = new_epoch_handle
            .await
            .expect("join new epoch task")
            .expect_err("epoch conflict must return retryable error");
        assert_eq!(
            err.code(),
            ErrorCode::OAuthError,
            "FlightClaim::EpochConflict MUST return retryable OAuthError, NEVER AuthRequired"
        );
    }
}
