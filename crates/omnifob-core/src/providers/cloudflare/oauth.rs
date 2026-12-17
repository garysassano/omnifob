//! Browser sign-in for Cloudflare (`type = "cloudflare"`, `sign_in = "oauth"`).
//!
//! The same flow as `wrangler login`: Authorization Code with PKCE and a
//! localhost callback, then silent renewal with the refresh token. Cloudflare
//! offers third-party clients no device flow, so signing in from another
//! device pastes back the address the browser ended on. The access token is never
//! handed out; it only mints the short-lived, account-owned tokens profiles
//! get, which needs the "Account API Tokens Write" scope (checked live on
//! 2026-10-09: an OAuth access token can create and delete account tokens in
//! every account approved on the consent page).

use anyhow::{Context, anyhow, bail};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::config::CloudflareConfig;
use crate::http::Retry;
use crate::oauth::{Loopback, PasteError, Pkce, code_in_redirect};
use crate::providers::sign_in;
use crate::{Error, Result, store};

const DASH: &str = "https://dash.cloudflare.com";

/// Where Cloudflare sends the browser back to. It must match a redirect URL
/// registered for the OAuth client.
pub const REDIRECT_URI: &str = "http://localhost:8977/callback";
const CALLBACK_PORT: u16 = 8977;

/// Renew the access token this long before it expires.
const RENEW_MARGIN: SignedDuration = SignedDuration::from_secs(60);

/// What minting needs whatever the templates: creating account tokens,
/// listing accounts, and a refresh token.
pub const BASE_SCOPES: &[&str] = &[
    "account-api-tokens.write",
    "account-settings.read",
    "memberships.read",
    "offline_access",
];

/// The OAuth scope that lets a sign-in mint each permission. A token minted
/// with OAuth may only carry permissions whose scope the consent granted
/// (Cloudflare refuses the rest, checked 2026-10-09). Scope IDs do not follow
/// the permission names, so they are listed here, from `GET /oauth/scopes`.
const PERMISSION_SCOPES: &[(&str, &str)] = &[
    ("Account Settings Read", "account-settings.read"),
    ("Agent Memory Write", "agent-memory.write"),
    ("AI Gateway Write", "aig.write"),
    ("AI Search Write", "ai-search.write"),
    ("Artifacts Write", "artifacts.write"),
    ("Browser Run Write", "browser-rendering.write"),
    ("Cache Purge", "cache-purge.write"),
    ("CF Agents Write", "cf-agents.write"),
    ("Cloudchamber Write", "cloudchamber.write"),
    ("D1 Read", "d1.read"),
    ("D1 Write", "d1.write"),
    ("DNS Read", "dns.read"),
    ("DNS Write", "dns.write"),
    ("Email Sending Write", "email-sending.write"),
    ("Flagship Write", "flagship.write"),
    ("Hyperdrive Write", "query-cache.write"),
    ("Images Write", "images.write"),
    ("Memberships Read", "memberships.read"),
    ("Pages Read", "page.read"),
    ("Pages Write", "page.write"),
    ("Pipelines Write", "pipelines.write"),
    ("Queues Read", "queues.read"),
    ("Queues Write", "queues.write"),
    ("Secrets Store Write", "secrets-store.write"),
    ("User Details Read", "user-details.read"),
    ("Vectorize Write", "vectorize.write"),
    ("Workers AI Write", "ai.write"),
    ("Workers CI Write", "workers-ci.write"),
    ("Workers Containers Write", "containers.write"),
    ("Workers KV Storage Read", "workers-kv-storage.read"),
    ("Workers KV Storage Write", "workers-kv-storage.write"),
    ("Workers Observability Write", "workers-observability.write"),
    (
        "Workers R2 Storage Bucket Item Read",
        "workers-r2-storage-bucket-item.read",
    ),
    (
        "Workers R2 Storage Bucket Item Write",
        "workers-r2-storage-bucket-item.write",
    ),
    ("Workers R2 Storage Read", "workers-r2.read"),
    ("Workers R2 Storage Write", "workers-r2.write"),
    ("Workers Routes Write", "workers-routes.write"),
    ("Workers Scripts Read", "workers-scripts.read"),
    ("Workers Scripts Write", "workers-scripts.write"),
    ("Workers Tail Read", "workers-tail.read"),
    ("Zone Read", "zone.read"),
    ("Zone Settings Read", "zone-settings.read"),
    ("Zone Settings Write", "zone-settings.write"),
];

/// The scope a permission needs, accepting the dashboard's "Edit" for "Write".
pub fn scope_for(permission: &str) -> Option<&'static str> {
    let lower = permission.to_lowercase();
    let write = match lower.rsplit_once(' ') {
        Some((base, "edit")) => format!("{base} write"),
        _ => lower.clone(),
    };
    PERMISSION_SCOPES
        .iter()
        .find(|(name, _)| name.to_lowercase() == write)
        .map(|(_, scope)| *scope)
}

/// The dashboard's OAuth endpoints; the context's `cloudflare_dash`
/// endpoint (`OMNIFOB_CLOUDFLARE_DASH`) overrides the host for testing.
fn dash() -> String {
    crate::Context::current()
        .endpoints()
        .cloudflare_dash
        .clone()
        .unwrap_or_else(|| DASH.to_string())
}

pub(super) fn token_key(integration: &str) -> String {
    format!("cloudflare/{integration}/oauth")
}

/// What the keychain keeps for a signed-in integration. Not `Debug`: it holds
/// the tokens.
#[derive(Clone, Serialize, Deserialize)]
struct Stored {
    access_token: String,
    expires_at: Timestamp,
    refresh_token: Option<String>,
    /// When `session` makes omnifob stop renewing and ask for a new sign-in.
    #[serde(default)]
    session_ends: Option<Timestamp>,
    /// The scopes the consent granted.
    scopes: Vec<String>,
    /// The OAuth client signed in through, which the refresh token belongs to.
    client_id: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<i64>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

fn client_id(integration: &str, config: &CloudflareConfig) -> anyhow::Result<String> {
    config.client_id.clone().with_context(|| {
        format!(
            "'{integration}' needs client_id: register an OAuth client for omnifob in the \
             dashboard (Manage Account > OAuth clients) with the redirect URL {REDIRECT_URI}"
        )
    })
}

/// The scopes to request: the base ones plus every scope the integration's
/// templates need or can use, so a template mints the same token whichever
/// way the integration signs in.
pub fn scopes(config: &CloudflareConfig) -> Vec<String> {
    let mut scopes = required_scopes(config);
    for template in super::templates(config).values() {
        scopes.extend(scopes_of(config, &template.optional));
    }
    scopes.sort();
    scopes.dedup();
    scopes
}

/// The scopes a sign-in cannot do without: the base ones, and those of every
/// permission a template requires. Optional ones may be declined on the
/// consent page.
fn required_scopes(config: &CloudflareConfig) -> Vec<String> {
    let mut scopes: Vec<String> = BASE_SCOPES.iter().map(|s| s.to_string()).collect();
    for template in super::templates(config).values() {
        scopes.extend(scopes_of(config, &template.permissions));
    }
    scopes
}

fn scopes_of(config: &CloudflareConfig, permissions: &[String]) -> Vec<String> {
    let account_owned = config.minting() == crate::config::CloudflareTokenType::Account;
    permissions
        .iter()
        .filter(|p| !(account_owned && p.eq_ignore_ascii_case("User Details Read")))
        .filter_map(|p| scope_for(p))
        .map(str::to_string)
        .collect()
}

/// The scopes the stored sign-in was granted; `None` when not signed in.
pub fn granted_scopes(integration: &str) -> anyhow::Result<Option<Vec<String>>> {
    Ok(store::get::<Stored>(&token_key(integration))?.map(|s| s.scopes))
}

/// Whether the stored sign-in fits the config: it granted every scope the
/// templates require, and went through the configured OAuth client. Asking
/// again for an optional one that was declined takes a forced sign-in.
pub fn session_matches(integration: &str, config: &CloudflareConfig) -> anyhow::Result<bool> {
    let Some(stored) = store::get::<Stored>(&token_key(integration))? else {
        return Ok(false);
    };
    Ok(same_client(&stored, config)
        && required_scopes(config)
            .iter()
            .all(|s| stored.scopes.contains(s)))
}

/// Whether `stored` went through the configured client.
fn same_client(stored: &Stored, config: &CloudflareConfig) -> bool {
    config.client_id.as_deref() == Some(stored.client_id.as_str())
}

/// The consent page URL.
fn authorize_url(client_id: &str, scopes: &[String], state: &str, challenge: &str) -> String {
    let mut url = reqwest::Url::parse(&format!("{}/oauth2/auth", dash())).expect("valid URL");
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", REDIRECT_URI)
        .append_pair("scope", &scopes.join(" "))
        .append_pair("state", state)
        .append_pair("code_challenge", challenge)
        .append_pair("code_challenge_method", "S256");
    url.to_string()
}

/// Signs in through the browser: calls `show` with the consent page URL,
/// waits for Cloudflare to redirect back, and stores the tokens. Returns
/// when the session ends, if the integration has a `session`.
pub async fn login(
    integration: &str,
    config: &CloudflareConfig,
    show: impl FnOnce(&str),
) -> anyhow::Result<Option<Timestamp>> {
    let attempt = Attempt::new(integration, config)?;
    let code = attempt.callback(show).await?;
    attempt.finish(config, &code).await
}

/// A sign-in under way. Its answer comes through the listener on this
/// machine or is pasted from another one, and the two can take turns: the
/// consent page it opened stays good until it is finished or too late.
/// Not `Debug`: it holds what redeems the code.
pub struct Attempt {
    integration: String,
    client_id: String,
    scopes: Vec<String>,
    pkce: Pkce,
    /// When the sign-in is given up, however it is answered.
    pub deadline: std::time::Instant,
}

impl Attempt {
    pub fn new(integration: &str, config: &CloudflareConfig) -> anyhow::Result<Self> {
        Ok(Self {
            integration: integration.to_string(),
            client_id: client_id(integration, config)?,
            scopes: scopes(config),
            pkce: Pkce::new()?,
            deadline: std::time::Instant::now() + crate::oauth::CALLBACK_TIMEOUT,
        })
    }

    /// The consent page.
    pub fn url(&self) -> String {
        authorize_url(
            &self.client_id,
            &self.scopes,
            &self.pkce.state,
            &self.pkce.challenge,
        )
    }

    /// Calls `show` with the consent page's URL and waits for a browser on
    /// this machine to come back with the code.
    pub async fn callback(&self, show: impl FnOnce(&str)) -> anyhow::Result<String> {
        let loopback = Loopback::bind(CALLBACK_PORT).with_context(|| {
            format!(
                "signing in with a browser on this machine (`fob login {} --device-code` in a terminal does without the port)",
                self.integration
            )
        })?;
        show(&self.url());
        let left = self
            .deadline
            .saturating_duration_since(std::time::Instant::now());
        loopback
            .code_within(left, "/callback", &self.pkce.state, "Cloudflare")
            .await
    }

    /// The code in the address that a browser elsewhere ended on.
    pub fn pasted(&self, address: &str) -> std::result::Result<String, PasteError> {
        code_in_redirect(address, REDIRECT_URI, &self.pkce.state, "Cloudflare")
    }

    /// Exchanges the code and stores the sign-in. Takes the attempt, as a
    /// code works once.
    pub async fn finish(
        self,
        config: &CloudflareConfig,
        code: &str,
    ) -> anyhow::Result<Option<Timestamp>> {
        // A terminal can still have input queued at the deadline, and a
        // library caller can hold the code after the listener has returned.
        if std::time::Instant::now() >= self.deadline {
            bail!("the sign-in was not completed in time");
        }
        let Attempt {
            integration,
            client_id,
            scopes: requested,
            pkce,
            ..
        } = self;
        let integration = integration.as_str();
        let now = Timestamp::now();
        let response = exchange(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT_URI),
            ("client_id", &client_id),
            ("code_verifier", &pkce.verifier),
        ])
        .await
        .map_err(anyhow::Error::from)
        .context("exchanging the sign-in code")?;
        if let Some(granted) = &response.scope
            && !granted.split(' ').any(|s| s == "account-api-tokens.write")
        {
            bail!(
                "the sign-in did not grant Account API Tokens Write, which minting needs; run \
             `fob login {integration} --force` and turn it on under Additional access > Sensitive \
             scopes, even if it is marked as required"
            );
        }
        let session_ends = config.session.map(|s| now.checked_add(s)).transpose()?;
        let stored = stored(response, now, None, session_ends, &requested, client_id)?;
        // Not while a renewal is under way, which would write back the sign-in
        // it read.
        let _lock = sign_in::lock(integration, sign_in::FOR_A_PERSON).await?;
        crate::cache::replacing_sign_in(integration, || {
            store::set(&token_key(integration), &stored)
        })?;
        crate::providers::ended::clear(integration);
        Ok(session_ends)
    }
}

/// Why the token endpoint gave no token.
#[derive(Debug, thiserror::Error)]
enum ExchangeError {
    /// An OAuth error answer (RFC 6749, section 5.2) to a client error.
    #[error("Cloudflare refused: {error} {description}")]
    Refused { error: String, description: String },
    /// Anything else: the network, a server error, an unexpected answer.
    #[error(transparent)]
    Other(anyhow::Error),
}

impl ExchangeError {
    /// Whether the refusal means the sign-in itself is over, rather than
    /// a problem that may pass.
    fn is_final(&self) -> bool {
        matches!(self, Self::Refused { error, .. }
            if matches!(error.as_str(), "invalid_grant" | "invalid_client" | "unauthorized_client"))
    }
}

async fn exchange(form: &[(&str, &str)]) -> std::result::Result<TokenResponse, ExchangeError> {
    let mut body = reqwest::Url::parse("http://localhost/").expect("valid URL");
    body.query_pairs_mut().extend_pairs(form);
    let other = |e: reqwest::Error| ExchangeError::Other(e.into());
    let http = crate::http::client();
    let endpoint = format!("{}/oauth2/token", dash());
    let encoded = body.query().unwrap_or_default().to_string();
    // A code works once, and so does a refresh token, which is replaced.
    let response = crate::http::send_with_retry(Retry::Once, || {
        http.post(&endpoint)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Accept", "application/json")
            .body(encoded.clone())
    })
    .await
    .map_err(other)?;
    let status = response.status();
    let text = crate::http::text(response, crate::http::Limit::Small)
        .await
        .map_err(ExchangeError::Other)?;
    if !status.is_success() {
        #[derive(Deserialize)]
        struct OauthError {
            error: String,
            #[serde(default)]
            error_description: Option<String>,
        }
        return Err(match serde_json::from_str::<OauthError>(&text) {
            Ok(e) if status.is_client_error() => ExchangeError::Refused {
                error: e.error,
                description: e.error_description.unwrap_or_default(),
            },
            _ => ExchangeError::Other(anyhow::anyhow!(
                "token endpoint answered {status}: {}",
                crate::redact::provider_error(&text)
            )),
        });
    }
    crate::redact::from_json(&text)
        .context("unexpected token response")
        .map_err(ExchangeError::Other)
}

fn stored(
    response: TokenResponse,
    now: Timestamp,
    previous_refresh: Option<String>,
    session_ends: Option<Timestamp>,
    previous_scopes: &[String],
    client_id: String,
) -> anyhow::Result<Stored> {
    let lifetime = SignedDuration::from_secs(response.expires_in.unwrap_or(3600));
    let scopes = match &response.scope {
        Some(granted) => granted.split_whitespace().map(str::to_string).collect(),
        None => previous_scopes.to_vec(),
    };
    Ok(Stored {
        scopes,
        access_token: response.access_token,
        expires_at: now.checked_add(lifetime)?,
        // Cloudflare rotates refresh tokens; keep the old one only when no
        // new one came back.
        refresh_token: response.refresh_token.or(previous_refresh),
        session_ends,
        client_id,
    })
}

fn load(integration: &str, config: &CloudflareConfig) -> Result<Stored> {
    let stored: Stored = store::get(&token_key(integration))?
        .ok_or_else(|| crate::providers::ended::not_signed_in(integration))?;
    // The refresh token works only with the client it was issued to, and
    // the config now names another one.
    if !same_client(&stored, config) {
        return Err(Error::needs_login(
            integration,
            format!(
                "'{integration}' was signed in through another OAuth client than its client_id"
            ),
        ));
    }
    if stored
        .session_ends
        .is_some_and(|end| end <= Timestamp::now())
    {
        return Err(Error::needs_login(
            integration,
            format!("the Cloudflare session of '{integration}' ended"),
        ));
    }
    Ok(stored)
}

/// Whether the access token can be used as it is. One already cut to the
/// session's end is used until then: renewing would give a token cut to
/// the same moment, and rotate the refresh token on every call.
fn lasts(stored: &Stored, now: Timestamp) -> bool {
    let left = stored.expires_at.duration_since(now);
    left > RENEW_MARGIN
        || (left > jiff::SignedDuration::ZERO
            && stored
                .session_ends
                .is_some_and(|end| stored.expires_at >= end))
}

/// Deletes the stored sign-in if it still holds `refresh_token`, so a
/// sign-in another process has just renewed (or made anew) is kept, and
/// notes `reason` for the calls that come after.
fn drop_if_current(integration: &str, refresh_token: &str, reason: &str) {
    if let Ok(Some(stored)) = store::get::<Stored>(&token_key(integration))
        && stored.refresh_token.as_deref() == Some(refresh_token)
        && store::delete(&token_key(integration)).unwrap_or(false)
    {
        crate::providers::ended::record(integration, reason);
    }
}

/// A current access token, renewed with the refresh token when it is about
/// to expire.
pub async fn access_token(integration: &str, config: &CloudflareConfig) -> Result<String> {
    current(integration, config, None).await
}

/// A new access token after Cloudflare rejected `rejected` before its time
/// (the grant was revoked, or the token rotated elsewhere).
pub async fn renew_rejected(
    integration: &str,
    config: &CloudflareConfig,
    rejected: &str,
) -> Result<String> {
    current(integration, config, Some(rejected)).await
}

/// The stored access token while it lasts, else a renewed one. With
/// `rejected`, renews unless the stored token is already another one.
///
/// Cloudflare rotates refresh tokens, so renewal runs under a lock shared by
/// every omnifob process and the sign-in is read again once it is held: a
/// process that waited gets the token the first one stored, instead of
/// spending the old refresh token a second time. A refusal of the sign-in
/// itself (`invalid_grant` and the like) forgets it and asks for a new one;
/// anything else (the network, a server error) keeps it for the next try.
async fn current(
    integration: &str,
    config: &CloudflareConfig,
    rejected: Option<&str>,
) -> Result<String> {
    let usable = |stored: &Stored, now| match rejected {
        Some(rejected) => stored.access_token != rejected,
        None => lasts(stored, now),
    };
    let stored = load(integration, config)?;
    if usable(&stored, Timestamp::now()) {
        return Ok(stored.access_token);
    }
    let lock = sign_in::lock(integration, sign_in::FOR_A_RENEWAL).await;
    let stored = load(integration, config)?;
    let now = Timestamp::now();
    if usable(&stored, now) {
        return Ok(stored.access_token);
    }
    let _lock = match lock {
        Ok(lock) => lock,
        Err(e) if rejected.is_none() && stored.expires_at > now => {
            tracing::debug!("using the Cloudflare sign-in as it is: {e:#}");
            return Ok(stored.access_token);
        }
        Err(e) => return Err(e.into()),
    };
    let Some(refresh) = stored.refresh_token.clone() else {
        return Err(Error::needs_login(
            integration,
            "the Cloudflare sign-in expired and cannot be renewed",
        ));
    };
    let client_id = client_id(integration, config)?;
    match exchange(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", &refresh),
        ("client_id", &client_id),
    ])
    .await
    {
        Ok(response) => {
            let renewed = stored_capped(
                response,
                now,
                refresh,
                stored.session_ends,
                &stored.scopes,
                client_id,
            )?;
            store::set(&token_key(integration), &renewed)?;
            Ok(renewed.access_token)
        }
        Err(e) if e.is_final() => {
            tracing::debug!("Cloudflare refused to renew: {e}");
            let reason =
                format!("Cloudflare no longer accepts the sign-in of '{integration}' ({e})");
            drop_if_current(integration, &refresh, &reason);
            Err(Error::needs_login(integration, reason))
        }
        Err(e) => {
            if rejected.is_none() && stored.expires_at > now {
                // Still valid for a little while; renewal is tried again on
                // the next use.
                tracing::debug!("renewing the Cloudflare sign-in failed: {e:#}");
                return Ok(stored.access_token);
            }
            Err(anyhow::anyhow!(
                "could not renew the Cloudflare sign-in of '{integration}': {e:#}; run `fob login {integration}` if this persists"
            )
            .into())
        }
    }
}

/// [`stored`], but never past the end of the session.
fn stored_capped(
    response: TokenResponse,
    now: Timestamp,
    previous_refresh: String,
    session_ends: Option<Timestamp>,
    previous_scopes: &[String],
    client_id: String,
) -> anyhow::Result<Stored> {
    let mut renewed = stored(
        response,
        now,
        Some(previous_refresh),
        session_ends,
        previous_scopes,
        client_id,
    )?;
    if let Some(end) = session_ends {
        renewed.expires_at = renewed.expires_at.min(end);
    }
    Ok(renewed)
}

pub fn is_signed_in(integration: &str) -> anyhow::Result<bool> {
    Ok(store::get::<Stored>(&token_key(integration))?.is_some())
}

/// When the sign-in ends: the session's end, or, without a session, when the
/// access token expires (it renews on next use).
pub fn sign_in_ends(integration: &str) -> anyhow::Result<Option<(Timestamp, bool)>> {
    Ok(
        store::get::<Stored>(&token_key(integration))?.map(|s| match s.session_ends {
            Some(end) => (end, false),
            None => (s.expires_at, s.refresh_token.is_some()),
        }),
    )
}

pub(crate) fn sign_in_state(integration: &str) -> anyhow::Result<crate::providers::SignIn> {
    Ok(match store::read::<Stored>(&token_key(integration))? {
        store::Read::Absent => {
            crate::providers::SignIn::SignedOut(crate::providers::SignedOutReason::NotSignedIn)
        }
        store::Read::Unreadable => {
            crate::providers::SignIn::SignedOut(crate::providers::SignedOutReason::OlderRelease)
        }
        store::Read::Present(s) => {
            let (expires_at, refreshable) = match s.session_ends {
                Some(end) => (end, false),
                None => (s.expires_at, s.refresh_token.is_some()),
            };
            crate::providers::SignIn::Session {
                expires_at,
                refreshable,
            }
        }
    })
}

/// Revokes the sign-in on Cloudflare, so the consent ends there too.
/// Returns whether there was one to revoke.
pub async fn revoke(integration: &str) -> anyhow::Result<bool> {
    let Some(stored) = store::get::<Stored>(&token_key(integration))? else {
        return Ok(false);
    };
    // Tokens are revoked with the client they were issued to, even after
    // the config moved to another one.
    let client_id = stored.client_id;
    let mut tokens = vec![("access_token", stored.access_token)];
    if let Some(refresh) = stored.refresh_token {
        tokens.insert(0, ("refresh_token", refresh));
    }
    let http = crate::http::client();
    // Each token is revoked even when the other fails; the first failure
    // is reported once both were tried.
    let mut failed = None;
    for (hint, token) in tokens {
        let mut body = reqwest::Url::parse("http://localhost/").expect("valid URL");
        body.query_pairs_mut()
            .append_pair("token", &token)
            .append_pair("token_type_hint", hint)
            .append_pair("client_id", &client_id);
        let outcome = http
            .post(format!("{}/oauth2/revoke", dash()))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body.query().unwrap_or_default().to_string())
            .send()
            .await;
        let problem = match outcome {
            Ok(response) if response.status().is_success() => None,
            Ok(response) => Some(anyhow!(
                "revoking the {hint} failed ({})",
                response.status()
            )),
            Err(e) => Some(anyhow!("revoking the {hint} failed: {}", e.without_url())),
        };
        if failed.is_none() {
            failed = problem;
        }
    }
    match failed {
        Some(e) => Err(e),
        None => Ok(true),
    }
}

pub fn logout(integration: &str) -> anyhow::Result<bool> {
    store::delete(&token_key(integration))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_cut_to_the_session_end_is_used_until_then() {
        let now = Timestamp::now();
        let stored = |expires_in: i64, session_ends: Option<i64>| Stored {
            access_token: "a".into(),
            expires_at: now
                .checked_add(SignedDuration::from_secs(expires_in))
                .unwrap(),
            refresh_token: Some("r".into()),
            session_ends: session_ends
                .map(|s| now.checked_add(SignedDuration::from_secs(s)).unwrap()),
            scopes: Vec::new(),
            client_id: "client".into(),
        };
        assert!(lasts(&stored(3600, None), now));
        assert!(!lasts(&stored(30, None), now));
        // Renewing could not go past the session's end.
        assert!(lasts(&stored(30, Some(30)), now));
        assert!(!lasts(&stored(30, Some(600)), now));
        assert!(!lasts(&stored(-1, Some(-1)), now));
    }

    #[test]
    fn permissions_map_to_scopes() {
        assert_eq!(scope_for("Pages Write"), Some("page.write"));
        assert_eq!(scope_for("Pages Read"), Some("page.read"));
        assert_eq!(scope_for("D1 Read"), Some("d1.read"));
        assert_eq!(scope_for("Queues Read"), Some("queues.read"));
        assert_eq!(
            scope_for("Workers KV Storage Read"),
            Some("workers-kv-storage.read")
        );
        assert_eq!(
            scope_for("Workers R2 Storage Read"),
            Some("workers-r2.read")
        );
        assert_eq!(
            scope_for("Workers R2 Storage Bucket Item Read"),
            Some("workers-r2-storage-bucket-item.read")
        );
        assert_eq!(scope_for("Cache Purge"), Some("cache-purge.write"));
        assert_eq!(scope_for("Zone Settings Read"), Some("zone-settings.read"));
        assert_eq!(scope_for("Zone Settings Edit"), Some("zone-settings.write"));
        assert_eq!(scope_for("hyperdrive edit"), Some("query-cache.write"));
        assert_eq!(scope_for("Made Up Permission"), None);
    }

    #[test]
    fn account_owned_oauth_skips_user_details_read() {
        let cfg =
            crate::Config::parse("[integrations.cf]\ntype = \"cloudflare\"\nclient_id = \"cid\"\n")
                .unwrap();
        let crate::Integration::Cloudflare(cf) = &cfg.integrations["cf"] else {
            panic!()
        };
        assert!(!scopes(cf).iter().any(|s| s == "user-details.read"));
    }

    #[test]
    fn builtin_templates_have_scopes() {
        for template in super::super::builtin_templates().values() {
            for permission in template.permissions.iter().chain(&template.optional) {
                assert!(scope_for(permission).is_some(), "{permission}");
            }
        }
    }

    #[test]
    fn consent_url_carries_pkce_and_scopes() {
        let url = reqwest::Url::parse(&authorize_url(
            "client",
            &["a.read".into(), "offline_access".into()],
            "st",
            "ch",
        ))
        .unwrap();
        let q: std::collections::BTreeMap<_, _> = url.query_pairs().collect();
        assert_eq!(q["client_id"], "client");
        assert_eq!(q["redirect_uri"], REDIRECT_URI);
        assert_eq!(q["scope"], "a.read offline_access");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["code_challenge"], "ch");
    }

    #[test]
    fn renewal_keeps_refresh_token_and_session_end() {
        let now: Timestamp = "2026-10-09T00:00:00Z".parse().unwrap();
        let end: Timestamp = "2026-10-09T00:30:00Z".parse().unwrap();
        let response = TokenResponse {
            access_token: "a".into(),
            expires_in: Some(3600),
            refresh_token: None,
            scope: None,
        };
        let renewed = stored_capped(
            response,
            now,
            "r".into(),
            Some(end),
            &["a.read".into()],
            "client".into(),
        )
        .unwrap();
        assert_eq!(renewed.refresh_token.as_deref(), Some("r"));
        assert_eq!(renewed.scopes, ["a.read"]);
        assert_eq!(renewed.expires_at, end);
    }
}
